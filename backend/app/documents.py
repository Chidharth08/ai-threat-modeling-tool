from dataclasses import dataclass, field
from functools import lru_cache
from io import BytesIO
from pathlib import Path
from typing import Any
from zipfile import BadZipFile, ZipFile

class UnsupportedDocument(ValueError):
    pass


class DocumentExtractionError(ValueError):
    pass


@dataclass(frozen=True)
class ExtractedAsset:
    kind: str
    page_number: int | None
    media_type: str
    data: bytes
    include_in_model: bool


@dataclass(frozen=True)
class DocumentExtraction:
    text: str
    assets: list[ExtractedAsset] = field(default_factory=list)


TYPE_BY_EXTENSION = {
    ".pdf": ("pdf", "application/pdf"),
    ".docx": ("docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    ".md": ("markdown", "text/markdown"),
    ".markdown": ("markdown", "text/markdown"),
    ".txt": ("text", "text/plain"),
    ".png": ("png", "image/png"),
    ".jpg": ("jpeg", "image/jpeg"),
    ".jpeg": ("jpeg", "image/jpeg"),
}


def identify_document(
    filename: str, content: bytes, claimed_media_type: str | None = None
) -> tuple[str, str]:
    extension = Path(filename).suffix.lower()
    expected = TYPE_BY_EXTENSION.get(extension)
    if expected is None:
        raise UnsupportedDocument("Unsupported file type")

    document_type, media_type = expected
    if claimed_media_type and claimed_media_type not in {media_type, "application/octet-stream"}:
        raise UnsupportedDocument("Declared media type does not match file extension")
    if document_type == "pdf" and not content.startswith(b"%PDF-"):
        raise UnsupportedDocument("File content does not match PDF extension")
    if document_type == "png" and not content.startswith(b"\x89PNG\r\n\x1a\n"):
        raise UnsupportedDocument("File content does not match PNG extension")
    if document_type == "jpeg" and not content.startswith(b"\xff\xd8\xff"):
        raise UnsupportedDocument("File content does not match JPEG extension")
    if document_type == "docx":
        _validate_docx_container(content)
    if document_type in {"text", "markdown"}:
        _decode_text(content)
    return document_type, media_type


def _validate_docx_container(content: bytes) -> None:
    try:
        with ZipFile(BytesIO(content)) as archive:
            names = set(archive.namelist())
            if "[Content_Types].xml" not in names or "word/document.xml" not in names:
                raise UnsupportedDocument("File content does not match DOCX extension")
            if len(names) > 1_000:
                raise UnsupportedDocument("DOCX contains too many entries")
            if any(info.flag_bits & 1 for info in archive.infolist()):
                raise UnsupportedDocument("Encrypted DOCX files are not supported")
            if sum(info.file_size for info in archive.infolist()) > 50 * 1024 * 1024:
                raise UnsupportedDocument("DOCX expanded content is too large")
    except BadZipFile as error:
        raise UnsupportedDocument("File content does not match DOCX extension") from error


def _decode_text(content: bytes) -> str:
    if b"\x00" in content:
        raise UnsupportedDocument("Binary content is not accepted as text")
    try:
        return content.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    except UnicodeDecodeError as error:
        raise UnsupportedDocument("Text files must use UTF-8") from error


@lru_cache(maxsize=4)
def _docling_converter(timeout_seconds: float, images_scale: float):
    from docling.datamodel.base_models import InputFormat
    from docling.datamodel.pipeline_options import PdfPipelineOptions
    from docling.document_converter import DocumentConverter, PdfFormatOption

    options = PdfPipelineOptions(
        document_timeout=timeout_seconds,
        enable_remote_services=False,
        allow_external_plugins=False,
        do_picture_description=False,
        generate_page_images=True,
        generate_picture_images=True,
        use_embedded_picture_images=True,
        images_scale=images_scale,
    )
    return DocumentConverter(
        format_options={InputFormat.PDF: PdfFormatOption(pipeline_options=options)}
    )


def _png_bytes(image: Any) -> bytes:
    output = BytesIO()
    image.convert("RGB").save(output, format="PNG", optimize=True)
    return output.getvalue()


def _extract_docling(
    document_type: str,
    content: bytes,
    *,
    converter: Any,
    max_pages: int,
    max_images: int,
    max_image_bytes: int,
) -> DocumentExtraction:
    from docling.datamodel.base_models import DocumentStream

    suffix = ".pdf" if document_type == "pdf" else ".docx"
    result = converter.convert(
        DocumentStream(name=f"document{suffix}", stream=BytesIO(content)),
        max_num_pages=max_pages,
        max_file_size=len(content),
    )
    document = result.document
    text = document.export_to_markdown().strip()

    candidates: list[ExtractedAsset] = []
    picture_pages: set[int] = set()
    for picture in document.pictures:
        image = picture.get_image(document)
        if image is None:
            continue
        page_number = picture.prov[0].page_no if picture.prov else None
        if page_number is not None:
            picture_pages.add(page_number)
        candidates.append(
            ExtractedAsset(
                kind="picture",
                page_number=page_number,
                media_type="image/png",
                data=_png_bytes(image),
                include_in_model=True,
            )
        )

    for page_key, page in document.pages.items():
        if page.image is None or page.image.pil_image is None:
            continue
        page_number = getattr(page, "page_no", None) or int(page_key)
        candidates.append(
            ExtractedAsset(
                kind="page",
                page_number=page_number,
                media_type="image/png",
                data=_png_bytes(page.image.pil_image),
                include_in_model=page_number not in picture_pages,
            )
        )

    assets: list[ExtractedAsset] = []
    byte_total = 0
    for asset in candidates:
        if len(assets) >= max_images:
            break
        if byte_total + len(asset.data) > max_image_bytes:
            continue
        assets.append(asset)
        byte_total += len(asset.data)
    return DocumentExtraction(text=text, assets=assets)


def extract_document(
    document_type: str,
    content: bytes,
    max_chars: int,
    *,
    converter: Any = None,
    max_pages: int = 20,
    max_images: int = 12,
    max_image_bytes: int = 12 * 1024 * 1024,
    timeout_seconds: float = 300,
    images_scale: float = 2.0,
) -> DocumentExtraction:
    try:
        if document_type in {"text", "markdown"}:
            extraction = DocumentExtraction(text=_decode_text(content))
        elif document_type in {"pdf", "docx"}:
            extraction = _extract_docling(
                document_type,
                content,
                converter=converter or _docling_converter(timeout_seconds, images_scale),
                max_pages=max_pages,
                max_images=max_images,
                max_image_bytes=max_image_bytes,
            )
        elif document_type in {"png", "jpeg"}:
            return DocumentExtraction(text="")
        else:
            raise UnsupportedDocument("Unsupported file type")
    except (UnsupportedDocument, DocumentExtractionError):
        raise
    except Exception as error:
        raise DocumentExtractionError("Document text extraction failed") from error

    if len(extraction.text) > max_chars:
        raise DocumentExtractionError("Extracted text exceeds the configured limit")
    return DocumentExtraction(text=extraction.text.strip(), assets=extraction.assets)

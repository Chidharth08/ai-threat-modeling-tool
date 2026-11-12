from io import BytesIO
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from docx import Document
from pypdf import PdfReader


class UnsupportedDocument(ValueError):
    pass


class DocumentExtractionError(ValueError):
    pass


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


def extract_document(document_type: str, content: bytes, max_chars: int) -> str:
    try:
        if document_type in {"text", "markdown"}:
            text = _decode_text(content)
        elif document_type == "pdf":
            reader = PdfReader(BytesIO(content), strict=False)
            if len(reader.pages) > 200:
                raise DocumentExtractionError("PDF page limit exceeded")
            text = "\n\n".join((page.extract_text() or "") for page in reader.pages)
        elif document_type == "docx":
            document = Document(BytesIO(content))
            parts = [paragraph.text for paragraph in document.paragraphs if paragraph.text]
            for table in document.tables:
                for row in table.rows:
                    parts.append(" | ".join(cell.text for cell in row.cells))
            text = "\n".join(parts)
        elif document_type in {"png", "jpeg"}:
            return ""
        else:
            raise UnsupportedDocument("Unsupported file type")
    except (UnsupportedDocument, DocumentExtractionError):
        raise
    except Exception as error:
        raise DocumentExtractionError("Document text extraction failed") from error

    if len(text) > max_chars:
        raise DocumentExtractionError("Extracted text exceeds the configured limit")
    return text.strip()

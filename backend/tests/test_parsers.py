from io import BytesIO
from types import SimpleNamespace

from docx import Document
from PIL import Image
from pypdf import PdfWriter

from app.documents import DocumentExtraction, extract_document


class FakePicture:
    prov = [SimpleNamespace(page_no=1)]

    def get_image(self, document):
        return Image.new("RGB", (640, 360), "white")


class FakeConverter:
    def __init__(self, markdown: str, *, picture: bool = True) -> None:
        self.markdown = markdown
        self.picture = picture
        self.call = None

    def convert(self, source, **kwargs):
        self.call = {"source": source, **kwargs}
        document = SimpleNamespace(
            pages={
                1: SimpleNamespace(
                    image=SimpleNamespace(pil_image=Image.new("RGB", (800, 1000), "white"))
                )
            },
            pictures=[FakePicture()] if self.picture else [],
            export_to_markdown=lambda: self.markdown,
        )
        return SimpleNamespace(document=document)


def test_docx_paragraph_and_table_extraction() -> None:
    document = Document()
    document.add_paragraph("Web client calls API")
    table = document.add_table(rows=1, cols=2)
    table.cell(0, 0).text = "Store"
    table.cell(0, 1).text = "PostgreSQL"
    buffer = BytesIO()
    document.save(buffer)

    converter = FakeConverter("# Design\n\nWeb client calls API\n\n| Store | PostgreSQL |")
    result = extract_document("docx", buffer.getvalue(), 200_000, converter=converter)
    assert "Web client calls API" in result.text
    assert "Store | PostgreSQL" in result.text


def test_pdf_uses_docling_markdown_and_prefers_picture_crop_for_model_input() -> None:
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    buffer = BytesIO()
    writer.write(buffer)
    converter = FakeConverter("<!-- image -->")
    result = extract_document(
        "pdf",
        buffer.getvalue(),
        200_000,
        converter=converter,
        max_pages=20,
        max_images=12,
        max_image_bytes=12 * 1024 * 1024,
    )

    assert isinstance(result, DocumentExtraction)
    assert result.text == "<!-- image -->"
    assert [asset.kind for asset in result.assets] == ["picture", "page"]
    assert result.assets[0].page_number == 1
    assert result.assets[0].include_in_model is True
    assert result.assets[1].include_in_model is False
    assert result.assets[0].data.startswith(b"\x89PNG")
    assert converter.call["max_num_pages"] == 20

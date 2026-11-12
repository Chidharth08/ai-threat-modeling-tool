from io import BytesIO

from docx import Document
from pypdf import PdfWriter

from app.documents import extract_document


def test_docx_paragraph_and_table_extraction() -> None:
    document = Document()
    document.add_paragraph("Web client calls API")
    table = document.add_table(rows=1, cols=2)
    table.cell(0, 0).text = "Store"
    table.cell(0, 1).text = "PostgreSQL"
    buffer = BytesIO()
    document.save(buffer)

    result = extract_document("docx", buffer.getvalue(), 200_000)
    assert "Web client calls API" in result
    assert "Store | PostgreSQL" in result


def test_pdf_is_parsed_without_executing_content() -> None:
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    buffer = BytesIO()
    writer.write(buffer)
    assert extract_document("pdf", buffer.getvalue(), 200_000) == ""

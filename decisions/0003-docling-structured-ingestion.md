# ADR 0003: Docling structured document ingestion

Status: accepted for Checkpoints A and B  
Date: 2026-11-13

## Decision

- Replace direct PDF/DOCX text extraction with local Docling conversion.
- Export structured Markdown for prompt text.
- For PDF, retain 144-DPI page renders and detected picture crops. For DOCX, retain detected pictures when available.
- Prefer picture crops for model input and use a page render only when that page has no detected picture, avoiding duplicate visual evidence.
- Persist a bounded asset manifest containing generated filename, kind, page number, media type, byte size, and whether the asset is included in model input.
- Disable Docling remote services, external plugins, and local picture-description generation.
- Continue treating all extracted text and images as untrusted evidence; OpenRouter receives them only after project consent.

## Rationale

The previous parser flattened diagram-heavy PDFs into an unordered list of labels and discarded arrows, grouping, and spatial relationships. A multimodal model cannot reconstruct a reliable DFD from that text alone. Docling preserves document reading order and supplies page/picture pixels so the model can inspect the actual architecture diagram.

Picture crops are usually the clearest diagram input. Page renders provide a safe fallback for vector-only or visually structured pages where no picture item is detected. Keeping both locally supports inspection, while the model-input flag avoids sending redundant copies.

## Consequences

- Installation is much larger because Docling includes PyTorch, layout models, OCR, and image libraries.
- The first PDF conversion may download local model artifacts and is significantly slower; later conversions reuse the cache.
- Extraction remains local after artifacts are cached, but clean setup needs network access for package/model downloads.
- Existing uploaded PDF/DOCX records are not silently reprocessed; users must upload them again to receive Docling assets.
- Automated tests use fake conversion results and never download models or call cloud providers.

"""Resource-limited child entry point for extracting text from one frozen PDF."""
from __future__ import annotations

import json
import sys
from io import BytesIO

EXIT_DEPENDENCY_MISSING = 3
MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_PAGES_PER_READ = 5
MAX_TEXT_CHARS = 30000
MAX_DOCUMENT_PAGES = 1000


def _emit(result: dict) -> None:
    # Bytes, not text: the output must be UTF-8 whatever the host code page is.
    sys.stdout.buffer.write(json.dumps(result, ensure_ascii=False).encode("utf-8", errors="replace"))
    sys.stdout.buffer.flush()


def main(argv: list[str]) -> int:
    try:
        from pypdf import PdfReader
    except ImportError:
        _emit({"error": "PDF_PARSER_DEPENDENCY_MISSING"})
        return EXIT_DEPENDENCY_MISSING
    try:
        first_page, page_count, max_chars = map(int, argv)
        if first_page < 1 or not 1 <= page_count <= MAX_PAGES_PER_READ:
            raise ValueError
        max_chars = max(100, min(max_chars, MAX_TEXT_CHARS))
        data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        if not data or len(data) > MAX_INPUT_BYTES:
            raise ValueError
        reader = PdfReader(BytesIO(data), strict=True)
        if reader.is_encrypted:
            raise ValueError
        total_pages = len(reader.pages)
        if total_pages > MAX_DOCUMENT_PAGES:
            raise ValueError
        pages = []
        remaining = max_chars
        if first_page > total_pages:
            _emit({"page_count": total_pages, "pages": [], "omitted_pages": []})
            return 0
        end_page = min(first_page + page_count - 1, total_pages)
        for number in range(first_page, end_page + 1):
            text = reader.pages[number - 1].extract_text() or ""
            clipped = text[:remaining]
            remaining -= len(clipped)
            pages.append({"page": number, "text": clipped, "truncated": len(clipped) < len(text)})
            if remaining <= 0:
                break
        omitted = list(range(first_page + len(pages), end_page + 1))
        _emit({"page_count": total_pages, "pages": pages, "omitted_pages": omitted})
        return 0
    except Exception:
        _emit({"error": "PDF_PARSE_FAILED"})
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    database_path: Path = Path(".data/app.sqlite3")
    upload_dir: Path = Path(".data/uploads")
    max_upload_bytes: int = 10 * 1024 * 1024
    max_extracted_chars: int = 500_000

    def prepare(self) -> None:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.upload_dir.mkdir(parents=True, exist_ok=True)

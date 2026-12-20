"""Local configuration. Never reuse the old session or database paths."""
import os
from pathlib import Path
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / '.env')
DATA = Path(os.getenv('MNEMORVUS_HOME') or ROOT / 'data')
DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
DB = DATA / 'research.sqlite'
DB_PATH = str(DATA / 'mnemorvus.db')
TELEGRAM_SESSION_NAME = 'local_reader_v2'
TELEGRAM_API_ID = os.getenv('TELEGRAM_API_ID')
TELEGRAM_API_HASH = os.getenv('TELEGRAM_API_HASH')
TELEGRAM_CHANNELS = [c.strip().lstrip('@') for c in os.getenv('TELEGRAM_CHANNELS','').split(',') if c.strip()]

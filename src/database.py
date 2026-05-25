from pathlib import Path
import sqlite3
import pandas as pd

DB_PATH = Path(__file__).resolve().parents[1] / "data" / "telecom_logs.db"


def get_connection(db_path: Path = DB_PATH):
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(db_path)


def save_logs_to_sqlite(df: pd.DataFrame, table_name: str = "parsed_logs", db_path: Path = DB_PATH) -> int:
    with get_connection(db_path) as conn:
        df.to_sql(table_name, conn, if_exists="append", index=False)
    return len(df)


def load_logs_from_sqlite(table_name: str = "parsed_logs", db_path: Path = DB_PATH) -> pd.DataFrame:
    if not db_path.exists():
        return pd.DataFrame()
    with get_connection(db_path) as conn:
        try:
            return pd.read_sql_query(f"SELECT * FROM {table_name}", conn)
        except Exception:
            return pd.DataFrame()


def clear_sqlite_table(table_name: str = "parsed_logs", db_path: Path = DB_PATH) -> None:
    with get_connection(db_path) as conn:
        conn.execute(f"DROP TABLE IF EXISTS {table_name}")

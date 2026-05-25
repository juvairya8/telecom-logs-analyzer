import sys
import pandas as pd


def load_data(csv_path: str) -> pd.DataFrame:
    return pd.read_csv(csv_path)


def event_summary(df: pd.DataFrame) -> pd.DataFrame:
    return df["event_code"].dropna().value_counts().reset_index(name="count").rename(columns={"index": "event_code"})


def severity_summary(df: pd.DataFrame) -> pd.DataFrame:
    return df["severity"].dropna().value_counts().sort_index().reset_index(name="count").rename(columns={"index": "severity"})


def top_interfaces(df: pd.DataFrame) -> pd.DataFrame:
    return df["interface"].dropna().value_counts().reset_index(name="count").rename(columns={"index": "interface"})


def top_users(df: pd.DataFrame) -> pd.DataFrame:
    return df["username"].dropna().value_counts().reset_index(name="count").rename(columns={"index": "username"})


def process_hog_stats(df: pd.DataFrame) -> pd.Series:
    values = df["processing_time_ms"].dropna()
    if values.empty:
        return pd.Series(dtype="float64")
    return values.describe()


def main():
    if len(sys.argv) < 2:
        print("Usage: python src/analyzer.py <parsed_csv>")
        sys.exit(1)

    df = load_data(sys.argv[1])

    print("\n=== Event Summary ===")
    print(event_summary(df).head(20).to_string(index=False))

    print("\n=== Severity Summary ===")
    print(severity_summary(df).to_string(index=False))

    print("\n=== Top Interfaces ===")
    print(top_interfaces(df).head(20).to_string(index=False))

    print("\n=== Top Users ===")
    print(top_users(df).head(20).to_string(index=False))

    print("\n=== Process Hog Stats ===")
    stats = process_hog_stats(df)
    print(stats.to_string() if not stats.empty else "No process hog values found")


if __name__ == "__main__":
    main()

import os
import sys

PROJECT_ROOT = os.path.abspath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC_DIR = os.path.join(PROJECT_ROOT, "src")
os.chdir(SRC_DIR)
sys.path.insert(0, SRC_DIR)

from run_pipeline import run_analysis, save_and_report

def main():
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print("Usage: python src\\main.py <path_to_log_csv>")
        print("Example: python src\\main.py data\\public_sample.csv")
        print("         python src\\main.py data\\synthetic_demo.csv")
        return

    path = args[0]
    if os.path.exists(os.path.join(PROJECT_ROOT, path)):
        csv_for_parser = os.path.join("..", path.replace("\\", "/"))
    else:
        csv_for_parser = path

    events, alerts, summary = run_analysis(csv_for_parser)
    save_and_report(events, alerts, summary)

if __name__ == "__main__":
    main()
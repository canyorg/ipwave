"""On GitHub every failed test is shown beside the run, readable without an account"""
import os


def pytest_runtest_logreport(report):
    if report.failed and os.environ.get("GITHUB_ACTIONS"):
        text = str(report.longrepr)[-900:].replace("%", "%25").replace("\r", "").replace("\n", "%0A")
        print(f"\n::error title={report.nodeid.split('::')[-1]}::{text}")

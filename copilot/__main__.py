"""Run: python -m copilot [--host 127.0.0.1] [--port 8100]"""
import argparse

import uvicorn


def main() -> None:
    p = argparse.ArgumentParser(prog="copilot")
    p.add_argument("--host", default="127.0.0.1", help="bind address (default: loopback only)")
    p.add_argument("--port", type=int, default=8100)
    a = p.parse_args()
    uvicorn.run("copilot.app:app", host=a.host, port=a.port)


if __name__ == "__main__":
    main()

"""Run the lab: python -m soc_lab [--host 127.0.0.1] [--port 8000]"""
import argparse

import uvicorn


def main() -> None:
    p = argparse.ArgumentParser(prog="soc_lab")
    p.add_argument("--host", default="127.0.0.1", help="bind address (default: loopback only)")
    p.add_argument("--port", type=int, default=8000)
    a = p.parse_args()
    uvicorn.run("soc_lab.app:app", host=a.host, port=a.port)


if __name__ == "__main__":
    main()

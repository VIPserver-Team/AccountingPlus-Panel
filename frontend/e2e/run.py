"""Run the browser acceptance suite: bring the disposable lab up, drive the built panel with headless Chrome, write the report, stop the lab.

    python frontend/e2e/run.py                      # all scenarios against frontend/dist, report in frontend/e2e/out/
    python frontend/e2e/run.py U03 U16              # only scenarios whose id starts with these
    python frontend/e2e/run.py --dist /path/to/dist --out /path/to/out

Needs Node >= 22 and Google Chrome (or CHROME_BIN). The lab is synthetic and local: no production, router, RADIUS or VPN server is touched. Exit status 1 when any check fails.
"""
import argparse
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("only", nargs="*", help="scenario id prefixes")
    parser.add_argument("--dist", default=str(ROOT / "frontend/dist"))
    parser.add_argument("--out", default=str(HERE / "out"))
    parser.add_argument("--csp", action="store_true", help="run the whole suite with the proposed security headers (a Content-Security-Policy violation fails the scenario)")
    args = parser.parse_args()
    if not shutil.which("node"):
        print("Node is required", file=sys.stderr)
        return 2
    port = free_port()
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    log = open(out / "lab.log", "w")
    lab = subprocess.Popen([sys.executable, str(HERE / "lab.py"), "--port", str(port), "--dist", args.dist, *(["--csp"] if args.csp else [])], stdout=subprocess.PIPE, stderr=log, text=True, cwd=ROOT)
    try:
        info = None
        deadline = time.time() + 90
        while time.time() < deadline:
            line = lab.stdout.readline()
            if line.startswith("LAB-READY "):
                info = json.loads(line[len("LAB-READY "):])
                break
            if lab.poll() is not None:
                break
        if not info:
            print("the lab did not start; see " + str(out / "lab.log"), file=sys.stderr)
            return 2
        print("lab ready on", info["base"], flush=True)
        result = subprocess.run(["node", str(HERE / "run.mjs"), info["base"], str(out), *args.only], cwd=ROOT, env={**os.environ, "NG_LAB_FOLDER": info["folder"]})
        return result.returncode
    finally:
        lab.terminate()
        try:
            lab.wait(timeout=10)
        except subprocess.TimeoutExpired:
            lab.kill()


if __name__ == "__main__":
    sys.exit(main())

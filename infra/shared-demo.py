"""Prepare/start/status/stop the approved shared authentication demo without publishing data services."""

import argparse
import json
from pathlib import Path
import sys
import time

from shared_demo_config import checked_origin
from shared_demo_control import compose, prepare_private, validate_owned_container, rollback_identity
from shared_demo_material import prepare
from shared_demo_probe import private_probe, check_http
from shared_demo_tunnel import start, stop, worker


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=[
            "prepare",
            "private-start",
            "probe",
            "start",
            "status",
            "stop",
            "worker",
            "login-test",
            "security-test",
            "rollback",
        ],
    )
    parser.add_argument("--workspace", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--origin")
    parser.add_argument("--instance")
    parser.add_argument("--no-human-testers", action="store_true")
    args = parser.parse_args()
    workspace = args.workspace.resolve()
    directory = workspace / "secrets/shared-demo"
    if args.action == "worker":
        worker(workspace, args.instance)
        return
    if args.action == "prepare":
        prepare(workspace, checked_origin(args.origin))
        print("Protected independent demo material prepared; values withheld.")
        return
    origin = json.loads((directory / "prepared.json").read_text())["origin"]
    if args.action == "private-start":
        print(json.dumps(prepare_private(workspace, directory)))
    elif args.action == "probe":
        print(json.dumps(private_probe(directory)))
    elif args.action == "start":
        private_probe(directory)
        confirmed = False
        try:
            instance = start(workspace)
            state = workspace / ".tools/shared-demo-process/state.json"
            for _ in range(30):
                status = json.loads(state.read_text()) if state.exists() else {}
                if status and not status.get("running"):
                    raise RuntimeError("Owned ngrok agent stopped: " + ",".join(status.get("error_codes", [])))
                if (
                    status.get("instance") != instance
                    or not status.get("endpoint_confirmed")
                    or status.get("reported_origin") != origin
                    or time.time() - status.get("heartbeat", 0) > 3
                ):
                    time.sleep(1)
                    continue
                try:
                    observations = check_http(origin)
                except Exception:
                    time.sleep(1)
                    continue
                status = json.loads(state.read_text())
                if (
                    status.get("running")
                    and status.get("instance") == instance
                    and status.get("endpoint_confirmed")
                    and status.get("reported_origin") == origin
                    and time.time() - status.get("heartbeat", 0) <= 3
                ):
                    confirmed = True
                    print(json.dumps({"public_origin": origin, "public_routes_verified": observations}))
                    return
                time.sleep(1)
            raise RuntimeError("Public route verification failed.")
        finally:
            if not confirmed:
                try:
                    stop(workspace)
                except Exception:
                    print("Owned tunnel shutdown is unconfirmed; inspect its state before retrying.", file=sys.stderr)
    elif args.action == "status":
        state = json.loads((workspace / ".tools/shared-demo-process/state.json").read_text())
        if (
            not state.get("running")
            or not state.get("mandatory_traffic_policy")
            or not state.get("endpoint_confirmed")
            or state.get("reported_origin") != origin
            or time.time() - state.get("heartbeat", 0) > 10
        ):
            raise RuntimeError("Owned verified endpoint is not currently ready.")
        print(json.dumps({"origin": origin, "routes": check_http(origin)}))
    elif args.action == "login-test":
        from shared_demo_login_test import login_test

        print(json.dumps(login_test(directory)))
    elif args.action == "security-test":
        if not args.no_human_testers:
            raise RuntimeError("Use --no-human-testers only before inviting users: this test resets demo rate budgets.")
        from shared_demo_security_test import security_test

        print(json.dumps(security_test(directory)))
    elif args.action in ("stop", "rollback"):
        stop(workspace)
        for service in ("demo-db", "demo-backend", "demo-ingress"):
            validate_owned_container(directory, service)
        compose(directory, "stop", "demo-ingress", "demo-backend", "demo-db")
        if args.action == "rollback":
            rollback_identity(workspace, directory)
        print("Owned demo tunnel/services stopped; persistent data and existing identity services preserved.")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(
            "FAILED: "
            + (str(error) if isinstance(error, RuntimeError) else type(error).__name__)
            + " (credentials withheld).",
            file=sys.stderr,
        )
        sys.exit(1)

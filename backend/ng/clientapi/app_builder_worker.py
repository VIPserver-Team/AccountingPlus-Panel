"""The Android App Builder worker: builds and signs one queued APK, then exits.

Runs as the unprivileged user `apbuilder` from accountingplus-android-builder.service (started by its .path unit when a job appears), with
the lowest CPU and I/O priority and a memory ceiling, so the panel, PostgreSQL and FreeRADIUS keep their resources. Standard library only.
Every value of the job is validated again here (the API is not trusted to have done it), and no value ever reaches a shell: Gradle gets
them as separate arguments, the resources get them XML-escaped. The build is offline: the SDK parts and the Gradle cache come from the
toolchain `vip` installed, so no Google server is needed.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from xml.sax.saxutils import escape

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ng.clientapi.app_builder import BUILD_ID, DOMAIN, NAME, PACKAGE, RESERVED_PACKAGES, VERSION, png_size  # noqa: E402

HOME = Path(os.environ.get("AP_ANDROID_HOME", "/var/lib/accountingplus-android"))
QUEUE = Path(os.environ.get("NG_APP_BUILDER_DIR", "/var/lib/vpnplus-nextgen/app-builder"))
JAVA = Path(os.environ.get("AP_JAVA_HOME", "/usr/lib/jvm/java-21-openjdk-amd64"))
ICON = '''<?xml version="1.0" encoding="utf-8"?>
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@android:color/white"/>
    <foreground><inset android:drawable="@drawable/ap_builder_logo" android:inset="18%"/></foreground>
</adaptive-icon>
'''
LEGACY = '<?xml version="1.0" encoding="utf-8"?>\n<bitmap xmlns:android="http://schemas.android.com/apk/res/android" android:src="@drawable/ap_builder_logo"/>\n'


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def write_status(folder: Path, status: dict):
    tmp = folder / ".status.json"
    tmp.write_text(json.dumps(status, indent=2))
    os.chmod(tmp, 0o660)
    os.replace(tmp, folder / "status.json")


def validate(job: dict):
    checks = (BUILD_ID.fullmatch(job.get("id", "")), NAME.fullmatch(job.get("app_name", "")), PACKAGE.fullmatch(job.get("package", "")),
              job.get("package") not in RESERVED_PACKAGES, VERSION.fullmatch(str(job.get("version_name", ""))),
              isinstance(job.get("version_code"), int) and 1 <= job["version_code"] <= 2_100_000_000, DOMAIN.fullmatch(job.get("primary", "")),
              not job.get("reserved") or DOMAIN.fullmatch(job["reserved"]))
    if not all(checks):
        raise ValueError("job_invalid")


def brand(tree: Path, job: dict, logo: bytes):
    width, height = png_size(logo)
    if width != height or not 192 <= width <= 2048:
        raise ValueError("logo_size")
    res = tree / "app/src/main/res"
    (res / "drawable-nodpi").mkdir(parents=True, exist_ok=True)
    (res / "drawable-nodpi/ap_builder_logo.png").write_bytes(logo)
    for folder, text in (("mipmap-anydpi-v26", ICON), ("mipmap-anydpi", LEGACY)):
        for name in ("ic_launcher.xml", "ic_launcher_round.xml"):
            (res / folder / name).write_text(text)
    label = escape(job["app_name"])
    named = lambda key, text: re.sub(r'(<string name="' + key + r'"[^>]*>)(.*?)(</string>)', lambda m: m.group(1) + label + m.group(3), text, flags=re.S)
    flavor = tree / "app/src/prod/res/values/flavor.xml"                       # the launcher label
    flavor.write_text(named("launcher_name", flavor.read_text()))
    for strings in res.glob("values*/strings.xml"):                            # the brand in the screens; "Created by VIPServerTeam" stays as the credit
        strings.write_text(named("brand_name", strings.read_text()).replace("VIP Server Team", label))


def build(job_file: Path):
    job = json.loads(job_file.read_text())
    folder = QUEUE / "builds" / job.get("id", "invalid")
    status = {**job, "state": "running", "started_at": now()}
    log = None
    try:
        validate(job)
        folder.mkdir(parents=True, exist_ok=True)
        write_status(folder, status)
        job_file.unlink()
        ready = json.loads((HOME / "READY.json").read_text())
        work = HOME / "work" / job["id"]
        shutil.rmtree(work, ignore_errors=True)
        shutil.copytree(HOME / "kit", work, symlinks=False)
        brand(work, job, (QUEUE / "logo.png").read_bytes())
        # one 2 GB build JVM with the Kotlin compiler inside it (the project's own 4 GB setting would not fit the service's memory ceiling)
        argv = [str(work / "gradlew"), "--offline", "--no-daemon", "--console=plain", "--max-workers=2", "-Dorg.gradle.jvmargs=-Xmx2g -XX:+UseParallelGC",
                "-Pkotlin.compiler.execution.strategy=in-process", ":app:assembleProdRelease",
                f"-PprebuiltNative={work / 'native'}", "-PbuiltInServers=false", f"-PappPackage={job['package']}",
                f"-PappVersionName={job['version_name']}", f"-PappVersionCode={job['version_code']}", f"-PaccountingUrl=https://{job['primary']}"]
        if job.get("reserved"):
            argv.append(f"-PaccountingBackupUrl=https://{job['reserved']}")
        env = {"PATH": "/usr/bin:/bin", "HOME": str(HOME), "JAVA_HOME": str(JAVA), "ANDROID_HOME": str(HOME / "sdk"), "ANDROID_SDK_ROOT": str(HOME / "sdk"),
               "GRADLE_USER_HOME": str(HOME / "gradle-home"), "VPNPLUS_SIGNING_PROPERTIES": str(HOME / "keys/signing.properties"),
               "GRADLE_OPTS": "-Xmx256m"}
        os.chmod(work / "gradlew", 0o755)
        log = (folder / "build.log").open("w")
        result = subprocess.run(argv, cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=3600, check=False)
        log.close()
        if result.returncode:
            raise RuntimeError("gradle_failed")
        apks = [p for p in (work / "app/build/outputs/apk/prod/release").glob("*.apk") if "arm64" not in p.name and "x86" not in p.name]
        if len(apks) != 1:
            raise RuntimeError("apk_not_found")
        target = folder / "app.apk"
        shutil.copyfile(apks[0], target)
        os.chmod(target, 0o640)
        status.update(state="done", finished_at=now(), sha256=hashlib.sha256(target.read_bytes()).hexdigest(), size=target.stat().st_size,
                      signer=ready.get("signer_sha256"), kit=ready.get("kit"))
        shutil.rmtree(work, ignore_errors=True)
    except (ValueError, RuntimeError, OSError, subprocess.TimeoutExpired, KeyError) as exc:
        if log is not None and not log.closed:
            log.close()
        status.update(state="failed", finished_at=now(), error=str(exc)[:200] if isinstance(exc, (ValueError, RuntimeError)) else type(exc).__name__)
        if job_file.exists():
            job_file.unlink()
    if folder.is_dir():
        write_status(folder, status)


def main():
    for job_file in sorted((QUEUE / "queue").glob("*.json"))[:1]:          # one build at a time; the path unit starts the worker again for the next
        build(job_file)


if __name__ == "__main__":
    main()

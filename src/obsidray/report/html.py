"""The offline HTML report: one file with its styles, script and logo inside."""

from base64 import b64encode
from hashlib import sha256
from pathlib import Path

from jinja2 import Environment, PackageLoader, StrictUndefined

from obsidray.engine.compliance import PROCESS_PLATFORM
from obsidray.models import Platform, Report
from obsidray.report.output import write_output
from obsidray.resources import GLOBAL_REGION, PACKAGE

PLATFORM_LABELS = {
    Platform.AWS: "AWS",
    Platform.AZURE: "Azure",
    Platform.GCP: "Google Cloud",
    Platform.OCI: "Oracle Cloud",
    Platform.ALIBABA: "Alibaba Cloud",
    Platform.KUBERNETES: "Kubernetes",
    Platform.M365: "Microsoft 365",
    Platform.GOOGLE_WORKSPACE: "Google Workspace",
    Platform.IAC: "IaC",
    Platform.AI: "AI services",
    PROCESS_PLATFORM: "Organisation",
}


def write_html(report: Report, folder: Path) -> None:
    """Write `report.html` into `folder`. Every value from the report is escaped."""
    env = Environment(
        loader=PackageLoader("obsidray"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    logo = PACKAGE.joinpath("templates/logo.webp").read_bytes()
    script = PACKAGE.joinpath("templates/report.js").read_text(encoding="utf-8")
    # The page's CSP allows this one script by its hash, so nothing injected can run.
    script_hash = b64encode(sha256(script.encode()).digest()).decode("ascii")
    page = env.get_template("report.html.j2").render(
        report=report,
        script=script,
        script_hash=script_hash,
        logo=f"data:image/webp;base64,{b64encode(logo).decode('ascii')}",
        platform_labels=PLATFORM_LABELS,
        area_labels={area.area: area.label for area in report.areas},
        ranks={item.key: item.rank for item in report.roadmap},
        global_region=GLOBAL_REGION,
    )
    write_output(folder / "report.html", page)

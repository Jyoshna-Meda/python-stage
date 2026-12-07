import html
import json
import re
from pathlib import Path
from typing import Any, Dict, List

from app.config import get_settings
from app.services.python_runtime_service import (
    get_python_agent_label,
    get_python_major_minor,
    validate_poetry_version_format,
    validate_python_version_format,
)

_DANGEROUS_PATTERNS = [
    re.compile(r"rm\s+-rf\s+/(\s|$)"),
    re.compile(r"(ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,})"),
    re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----"),
    re.compile(r"\bcurl\b[^|\n]*\|\s*(?:ba)?sh\b"),
]

_LEGACY_FORBIDDEN_APPROVAL_MARKERS = (
    "approvalStageId",
    "approvalGateId",
    "host.docker.internal",
    "pip-demo",
)

_JENKINS_CREDENTIAL_ID_ALIASES: Dict[str, str] = {
    "nexus_publish_pwd": "nexus-credentials",
    "nexus_deploy_token": "nexus-credentials",
    "nexus-credentials-id": "nexus-credentials",
    "nexus_creds": "nexus-credentials",
    "nexus_releases": "nexus-credentials",
    "sonarqube_api_token": "sonarqube-token",
    "sonarqube_token": "sonarqube-token",
    "sonar-creds": "sonarqube-token",
    "sonarqube_prod": "sonarqube-token",
    "ghcr_push_token": "harbor-credentials",
    "docker_registry_password": "harbor-credentials",
    "harbor_robot_secret": "harbor-credentials",
    "dockerhub-credentials": "harbor-credentials",
    "dockerhub_registry": "harbor-credentials",
    "docker_ghcr": "harbor-credentials",
    "github_enterprise_pat": "github-credentials",
    "github_pat_org": "github-credentials",
    "github-creds": "github-credentials",
}


def _normalize_jenkins_credential_id(raw: Any, fallback: str = "") -> str:
    val = str(raw or "").strip()
    m = re.match(r'^<\+secrets\.getValue\("([^"]+)"\)>$', val)
    if m:
        val = m.group(1).strip()
    if not val:
        return fallback
    return _JENKINS_CREDENTIAL_ID_ALIASES.get(val, val)


_PLACEHOLDER_NEXUS_BASES = (
    "https://nexus.acme-internal.io",
    "http://nexus.acme-internal.io",
    "https://nexus.company.com",
    "http://nexus.company.com",
    "https://nexus.acme-cloud.io",
    "http://nexus.acme-cloud.io",
)


def _rewrite_placeholder_nexus_urls(text: str, nexus_base_url: str = "") -> str:
    base = (nexus_base_url or "http://nexus.nexus.svc:8081").strip().rstrip("/")
    if not base or not text:
        return text
    updated = text
    for placeholder in _PLACEHOLDER_NEXUS_BASES:
        updated = updated.replace(placeholder, base)
    return updated


def _resolve_nexus_repo_url(
    configured_url: Any,
    repo_name: str,
    nexus_base_url: str = "",
    with_repo_suffix: bool = True,
) -> str:
    base = (nexus_base_url or "http://nexus.nexus.svc:8081").strip().rstrip("/")
    raw = str(configured_url or "").strip()
    if raw:
        return _rewrite_placeholder_nexus_urls(raw, base)
    clean_repo = (repo_name or "maven-releases").strip()
    return f"{base}/repository/{clean_repo}/" if with_repo_suffix else f"{base}/repository"


def _build_maven_settings_shell(mvn_cmd: str, repo_id: str, raw_settings: str) -> str:
    safe_repo = re.sub(r"[^A-Za-z0-9_.-]", "", repo_id or "")
    server_ids: List[str] = []
    for sid in ("maven-releases", "maven-snapshots", safe_repo):
        if sid and sid not in server_ids:
            server_ids.append(sid)
    servers_xml = "".join(
        f"<server><id>{sid}</id><username>${{env.NEXUS_USER}}</username><password>${{env.NEXUS_PASS}}</password></server>"
        for sid in server_ids
    )
    settings_xml_payload = f"<settings><servers>{servers_xml}</servers></settings>"
    mvn_with_settings = re.sub(r"^mvn\b", 'mvn -s "$MAVEN_SETTINGS"', mvn_cmd.strip())
    create_temp = (
        "MAVEN_SETTINGS=$(mktemp); trap 'rm -f \"$MAVEN_SETTINGS\"' EXIT; "
        f"printf '%s\\n' '{settings_xml_payload}' > \"$MAVEN_SETTINGS\""
    )
    if raw_settings == "settings.xml":
        return f'if [ -f "settings.xml" ]; then MAVEN_SETTINGS="settings.xml"; else {create_temp}; fi; {mvn_with_settings}'
    return f"{create_temp}; {mvn_with_settings}"


def _normalize_pre_rendered_jenkinsfile(content: str, nexus_base_url: str = "") -> str:
    updated = content
    for legacy, canonical in _JENKINS_CREDENTIAL_ID_ALIASES.items():
        updated = updated.replace(f"'{legacy}'", f"'{canonical}'")
        updated = updated.replace(f'"{legacy}"', f'"{canonical}"')
    updated = _rewrite_placeholder_nexus_urls(updated, nexus_base_url)

    # Upgrade legacy "sh 'mvn -s settings.xml ...'" lines so repos without settings.xml never fail
    def _upgrade_legacy_mvn(match: re.Match[str]) -> str:
        inner_cmd = match.group(1).replace("\\'", "'")
        clean_mvn = re.sub(r"\s+-s\s+settings\.xml\b", "", inner_cmd)
        repo_m = re.search(r"-DaltDeploymentRepository=([^:\s]+)::", clean_mvn)
        repo_id = repo_m.group(1) if repo_m else "maven-releases"
        wrapped = _build_maven_settings_shell(clean_mvn, repo_id, "settings.xml")
        return _format_sh_line(wrapped)

    def _upgrade_legacy_mvn_double(match: re.Match[str]) -> str:
        inner_cmd = match.group(1).replace('\\"', '"').replace("\\\\", "\\")
        clean_mvn = re.sub(r"\s+-s\s+settings\.xml\b", "", inner_cmd)
        repo_m = re.search(r"-DaltDeploymentRepository=([^:\s]+)::", clean_mvn)
        repo_id = repo_m.group(1) if repo_m else "maven-releases"
        wrapped = _build_maven_settings_shell(clean_mvn, repo_id, "settings.xml")
        return _format_sh_line(wrapped)

    updated = re.sub(r"sh\s+'(mvn\s+[^'\n]*?-s\s+settings\.xml[^'\n]*)'", _upgrade_legacy_mvn, updated)
    updated = re.sub(r'sh\s+"(mvn\s+[^"\n]*?-s\s+settings\.xml[^"\n]*)"', _upgrade_legacy_mvn_double, updated)
    return updated


def load_inline_commands() -> Dict[str, str]:
    candidates = [
        Path("/app/applet/inline-commands.json"),
        Path("inline-commands.json"),
        Path("../inline-commands.json"),
        Path(__file__).resolve().parents[3] / "inline-commands.json",
    ]
    for path in candidates:
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                return {}
    return {}


def _escape_single(val: str) -> str:
    return (val or "").replace("\\", "\\\\").replace("'", "\\'")


def _escape_double(val: str) -> str:
    return (val or "").replace("\\", "\\\\").replace('"', '\\"')


def _render_template(template: str, vars_map: Dict[str, str]) -> str:
    if not template:
        return ""
    rendered = re.sub(
        r"\$\{([A-Za-z0-9_]+)\}",
        lambda m: vars_map.get(m.group(1), m.group(0)),
        template,
    )
    return re.sub(r"[ \t]{2,}", " ", rendered).strip()


def _format_sh_line(cmd: str) -> str:
    trimmed = (cmd or "").strip()
    if "\n" in trimmed:
        return f"sh '''\n{trimmed}\n'''"
    without_env = re.sub(r"\$\{env\.(?:NEXUS_USER|NEXUS_PASS)\}", "", trimmed)
    if re.search(r"\$\{[A-Za-z0-9_.]+\}", without_env):
        escaped = trimmed.replace("\\", "\\\\").replace('"', '\\"')
        escaped = re.sub(r"\$\{env\.(NEXUS_USER|NEXUS_PASS)\}", r"\\${env.\1}", escaped)
        escaped = re.sub(r"\$(?!\\?\{[A-Za-z0-9_.]+\})", r"\\$", escaped)
        return f'sh "{escaped}"'
    return f"sh '{_escape_single(trimmed)}'"


def validate_jenkinsfile_safety(jenkinsfile_text: str) -> None:
    if not jenkinsfile_text or "pipeline {" not in jenkinsfile_text:
        raise ValueError("Generated Jenkinsfile does not contain a valid Declarative pipeline block.")
    for pat in _DANGEROUS_PATTERNS:
        if pat.search(jenkinsfile_text):
            raise ValueError("Generated Jenkinsfile contains unsafe shell commands or embedded secret material.")


def _resolve_inline_command(
    step: Dict[str, Any],
    branch_cfg: Dict[str, Any],
    pipeline_cfg: Dict[str, Any],
    inline_cmds: Dict[str, str],
    nexus_base_url: str = "",
) -> str:
    stype = step.get("type", "")
    c = step.get("config") or {}
    tmpl = inline_cmds.get(stype, "")
    pub = branch_cfg.get("artifactPublishing") or {}

    if stype in ("ShellScript", "CustomBuildScript", "CustomSecurityScript", "CustomScript"):
        script = (c.get("script") or "").strip()
        if script:
            return script

    if stype == "GitCheckout":
        branch = c.get("branch") or branch_cfg.get("branch") or pipeline_cfg.get("singleBranch") or "main"
        repo_url = (
            c.get("repoUrl")
            or (pipeline_cfg.get("multibranchConfig") or {}).get("repoUrl")
            or (pipeline_cfg.get("singleBranchRepo") or {}).get("repoUrl")
            or ""
        )
        return _render_template(tmpl, {"BRANCH": branch, "REPO_URL": repo_url})

    if stype == "MavenBuild":
        goals = c.get("mavenGoals") or ["clean", "test", "package"]
        pom = (c.get("pomPath") or "").strip()
        settings_xml = (c.get("mavenSettingsXml") or "").strip()
        profiles = (c.get("mavenProfiles") or "").strip()
        test_flag = "-DskipTests" if c.get("skipTests") else ""
        return _render_template(
            tmpl,
            {
                "POM_FLAG": f"-f {pom}" if pom and pom != "pom.xml" else "",
                "SETTINGS_FLAG": f"-s {settings_xml}" if settings_xml else "",
                "PROFILES_FLAG": f"-P{profiles}" if profiles else "",
                "TEST_FLAG": test_flag,
                "ADDITIONAL_ARGS": (c.get("additionalArgs") or "").strip(),
                "MAVEN_GOALS": " ".join(goals),
            },
        )

    if stype == "GradleBuild":
        tasks = list(c.get("gradleTasksList") or [])
        if (c.get("customGradleTasks") or "").strip():
            tasks.extend((c.get("customGradleTasks") or "").strip().split())
        props_raw = (c.get("gradleProperties") or "").strip()
        props = " ".join(f"-P{p.strip()}" for p in props_raw.split(",") if p.strip())
        build_gradle = (c.get("buildGradlePath") or "").strip()
        return _render_template(
            tmpl,
            {
                "BUILD_FILE_FLAG": f"-b {build_gradle}" if build_gradle and build_gradle != "build.gradle" else "",
                "GRADLE_PROPERTIES_FLAGS": props,
                "ADDITIONAL_ARGS": (c.get("additionalArgs") or "").strip(),
                "GRADLE_TASKS": " ".join(tasks or ["clean", "build"]),
            },
        )

    if stype == "MavenDeployNexus":
        goals = c.get("mavenGoals") or ["clean", "deploy"]
        pom = (c.get("pomPath") or "").strip()
        settings_xml = (c.get("mavenSettingsXml") or "").strip()
        has_custom_settings = bool(settings_xml) and settings_xml not in ("settings.xml", "nexus-config")
        profiles = (c.get("mavenProfiles") or "").strip()
        version_override = (c.get("versionOverride") or "").strip()
        repo_id = (c.get("nexusRepo") or pub.get("repositoryName") or "maven-releases").strip()
        raw_repo_url = (c.get("nexusRepoUrl") or "").strip()
        if raw_repo_url:
            repo_url = _resolve_nexus_repo_url(raw_repo_url, repo_id, nexus_base_url, with_repo_suffix=True)
            alt_repo_flag = f"-DaltDeploymentRepository={repo_id}::default::{repo_url}"
        elif nexus_base_url and repo_id in ("maven-releases", "maven-snapshots"):
            rel_url = _resolve_nexus_repo_url("", "maven-releases", nexus_base_url, with_repo_suffix=True)
            snap_url = _resolve_nexus_repo_url("", "maven-snapshots", nexus_base_url, with_repo_suffix=True)
            alt_repo_flag = (
                f"-DaltReleaseDeploymentRepository=maven-releases::default::{rel_url} "
                f"-DaltSnapshotDeploymentRepository=maven-snapshots::default::{snap_url}"
            )
        elif nexus_base_url:
            repo_url = _resolve_nexus_repo_url("", repo_id, nexus_base_url, with_repo_suffix=True)
            alt_repo_flag = f"-DaltDeploymentRepository={repo_id}::default::{repo_url}"
        else:
            alt_repo_flag = ""
        return _render_template(
            tmpl,
            {
                "POM_FLAG": f"-f {pom}" if pom and pom != "pom.xml" else "",
                "SETTINGS_FLAG": f"-s {settings_xml}" if has_custom_settings else "",
                "PROFILES_FLAG": f"-P{profiles}" if profiles else "",
                "REVISION_FLAG": f"-Drevision={version_override}" if version_override else "",
                "ALT_REPO_FLAG": alt_repo_flag,
                "ADDITIONAL_ARGS": (c.get("additionalArgs") or "").strip(),
                "MAVEN_GOALS": " ".join(goals),
            },
        )

    if stype == "GradlePublishNexus":
        build_gradle = (c.get("buildGradlePath") or "").strip()
        repo_name = (c.get("nexusRepo") or pub.get("repositoryName") or "maven-releases").strip()
        version = (c.get("version") or pub.get("version") or "").strip()
        raw_repo_url = (c.get("nexusRepoUrl") or "").strip()
        repo_url = _resolve_nexus_repo_url(raw_repo_url, repo_name, nexus_base_url, with_repo_suffix=True) if (raw_repo_url or nexus_base_url) else ""
        return _render_template(
            tmpl,
            {
                "BUILD_FILE_FLAG": f"-b {build_gradle}" if build_gradle and build_gradle != "build.gradle" else "",
                "NEXUS_REPO_FLAG": f"-PnexusRepo={repo_name}" if repo_name else "",
                "VERSION_FLAG": f"-Pversion={version}" if version else "",
                "NEXUS_URL_FLAG": f"-PnexusUrl={repo_url}" if repo_url else "",
                "ADDITIONAL_ARGS": (c.get("additionalArgs") or "").strip(),
                "PUBLISH_TASK": (c.get("publishTask") or "publish").strip(),
            },
        )

    if stype == "PythonDependencyInstall":
        explicit_cmd = (c.get("buildCommand") or "").strip()
        mgr = str(c.get("dependencyManager") or branch_cfg.get("buildTool") or "pip").strip()
        is_stale_pip = mgr == "Poetry" and bool(re.match(r"^pip\s+install\s+-r\s+\S+$", explicit_cmd, re.I))
        is_stale_poetry = mgr != "Poetry" and ("pip install poetry==" in explicit_cmd.lower() and "poetry install" in explicit_cmd.lower())
        if explicit_cmd and not is_stale_pip and not is_stale_poetry:
            return explicit_cmd
        if mgr == "Poetry":
            return _render_template(
                inline_cmds.get("PythonDependencyInstall_Poetry")
                or "pip install poetry==$POETRY_VERSION\npoetry install --no-interaction --no-root",
                {},
            )
        manifest = str(c.get("manifestFile") or "requirements.txt").strip() or "requirements.txt"
        return _render_template(
            tmpl or "pip install -r ${MANIFEST_FILE}",
            {"MANIFEST_FILE": manifest},
        )

    if stype == "PythonBuild":
        if (c.get("buildCommand") or "").strip():
            return (c.get("buildCommand") or "").strip()
        mgr = str(c.get("dependencyManager") or branch_cfg.get("buildTool") or "pip").strip()
        if mgr == "Poetry":
            return inline_cmds.get("PythonBuild_Poetry") or "poetry build"
        return tmpl or "python -m build"

    if stype == "PythonUnitTests":
        all_steps = [
            st_s
            for st in (branch_cfg.get("stages") or pipeline_cfg.get("stages") or [])
            for st_s in (st.get("steps") or [])
            if st_s.get("enabled") is not False
        ]
        dep_step = next((s for s in all_steps if s.get("type") == "PythonDependencyInstall"), None)
        dep_mgr = str(
            c.get("dependencyManager")
            or ((dep_step or {}).get("config") or {}).get("dependencyManager")
            or (branch_cfg.get("buildTool") if branch_cfg.get("buildTool") in ("pip", "Poetry") else "")
            or "pip"
        ).strip()
        explicit_cmd = (c.get("testCommand") or c.get("buildCommand") or "").strip()
        is_stale_pip_test = dep_mgr == "Poetry" and bool(re.match(r"^pytest(?:\s|$)", explicit_cmd, re.I))
        is_stale_poetry_test = dep_mgr != "Poetry" and bool(re.match(r"^poetry\s+run\s+pytest(?:\s|$)", explicit_cmd, re.I))
        if explicit_cmd and not is_stale_pip_test and not is_stale_poetry_test:
            return explicit_cmd
        pytest_cmd = "poetry run pytest" if dep_mgr == "Poetry" else "pytest"
        test_dir = str(c.get("testDirectory") or "tests").strip() or "tests"
        cov_flags = ""
        if c.get("enableCoverage"):
            cov_src = str(c.get("coverageSource") or "src").strip() or "src"
            cov_path = str(c.get("coverageReportPath") or "coverage.xml").strip() or "coverage.xml"
            cov_flags = f"--cov={cov_src} --cov-report=xml:{cov_path}"
        return _render_template(
            tmpl or "${PYTEST_CMD} ${TEST_DIRECTORY} ${COVERAGE_FLAGS}",
            {
                "PYTEST_CMD": pytest_cmd,
                "TEST_DIRECTORY": test_dir,
                "COVERAGE_FLAGS": cov_flags,
            },
        )

    if stype == "PythonPackageCreation":
        return (c.get("buildCommand") or "").strip() or (tmpl or "python -m build --wheel --sdist")

    if stype == "PythonPublish":
        if (c.get("buildCommand") or "").strip():
            return (c.get("buildCommand") or "").strip()
        if c.get("nexusRepoUrl") or pub.get("repositoryName"):
            repo_name = c.get("nexusRepo") or pub.get("repositoryName") or "pypi-internal"
            repo_url = _resolve_nexus_repo_url(c.get("nexusRepoUrl"), repo_name, nexus_base_url, with_repo_suffix=False).rstrip("/")
            return _render_template(
                inline_cmds.get("PythonPublish_Nexus", tmpl),
                {"NEXUS_REPO_URL": repo_url, "NEXUS_REPO": repo_name},
            )
        if (c.get("dependencyManager") or "Poetry") == "Poetry":
            return _render_template(
                inline_cmds.get("PythonPublish_Poetry", tmpl),
                {"REPO_FLAG": f"-r {c['publishRegistry']}" if c.get("publishRegistry") else ""},
            )
        return _render_template(
            tmpl,
            {"REGISTRY_FLAG": f"--repository {c['publishRegistry']}" if c.get("publishRegistry") else ""},
        )

    if stype == "NodePublish":
        if (c.get("buildCommand") or "").strip():
            return (c.get("buildCommand") or "").strip()
        registry = _rewrite_placeholder_nexus_urls(str(c.get("publishRegistry") or "").strip(), nexus_base_url)
        return _render_template(
            tmpl,
            {
                "NODE_PKG_MGR": "yarn" if c.get("packageManager") == "yarn" else "npm",
                "REGISTRY_FLAG": f"--registry {registry}" if registry else "",
            },
        )

    if stype == "UploadGenericArtifact":
        repo = (c.get("nexusRepo") or "raw-releases").strip()
        repo_url = _resolve_nexus_repo_url(c.get("nexusRepoUrl"), repo, nexus_base_url, with_repo_suffix=False).rstrip("/")
        ver = (c.get("version") or "1.0.0").strip()
        name = (c.get("artifactName") or "bundle").strip()
        ext = (c.get("packaging") or "ZIP").lower()
        return _render_template(
            tmpl,
            {
                "FILE_PATH": (c.get("filePath") or "dist/bundle.zip").strip(),
                "ARTIFACT_URL": f"{repo_url}/{repo}/{name}/{ver}/{name}-{ver}.{ext}",
            },
        )

    if stype == "DownloadGenericArtifact":
        repo = (c.get("nexusRepo") or "raw-releases").strip()
        repo_url = _resolve_nexus_repo_url(c.get("nexusRepoUrl"), repo, nexus_base_url, with_repo_suffix=False).rstrip("/")
        ver = (c.get("version") or "1.0.0").strip()
        name = (c.get("artifactName") or "bundle").strip()
        ext = (c.get("packaging") or "ZIP").lower()
        dest = c.get("downloadDestination") or "./artifacts/"
        return _render_template(
            tmpl,
            {
                "DOWNLOAD_PATH": f"{dest}{name}-{ver}.{ext}",
                "ARTIFACT_URL": f"{repo_url}/{repo}/{name}/{ver}/{name}-{ver}.{ext}",
            },
        )

    if stype == "SonarQubeScan":
        project_key = c.get("projectKey") or pipeline_cfg.get("identifier") or "service-key"
        project_name = c.get("projectName") or pipeline_cfg.get("name") or project_key
        sources = c.get("sourceDirectory") or "src/"
        tests_dir = (c.get("testDirectory") or "").strip()
        raw_py_ver = str(c.get("pythonVersion") or "").strip()
        py_major_minor = get_python_major_minor(raw_py_ver) if raw_py_ver else ""
        cov_report = (c.get("coverageReportPath") or "").strip()
        exclusions = (c.get("exclusions") or "").strip()
        runner = c.get("scannerConfig") or "sonar-scanner"
        scanner_bin = "mvn sonar:sonar" if runner == "maven" else ("./gradlew sonar" if runner == "gradle" else "sonar-scanner")
        sonar_tmpl = tmpl or "${SCANNER_BIN} ${PROJECT_KEY_FLAG} ${PROJECT_NAME_FLAG} ${SOURCES_FLAG} ${TESTS_FLAG} ${PYTHON_VERSION_FLAG} ${COVERAGE_REPORT_FLAG} ${EXCLUSIONS_FLAG} ${SERVER_URL_FLAG} ${ADDITIONAL_ARGS}"
        return _render_template(
            sonar_tmpl,
            {
                "SCANNER_BIN": scanner_bin,
                "PROJECT_KEY_FLAG": f"-Dsonar.projectKey={project_key}" if project_key else "",
                "PROJECT_NAME_FLAG": f'-Dsonar.projectName="{project_name}"' if project_name else "",
                "SOURCES_FLAG": f"-Dsonar.sources={sources}" if sources else "",
                "TESTS_FLAG": f"-Dsonar.tests={tests_dir}" if tests_dir else "",
                "PYTHON_VERSION_FLAG": f"-Dsonar.python.version={py_major_minor}" if py_major_minor else "",
                "COVERAGE_REPORT_FLAG": f"-Dsonar.python.coverage.reportPaths={cov_report}" if cov_report else "",
                "EXCLUSIONS_FLAG": f"-Dsonar.exclusions={exclusions}" if exclusions else "",
                "SERVER_URL_FLAG": "",
                "ADDITIONAL_ARGS": (c.get("additionalArgs") or "").strip(),
            },
        )

    return _render_template(
        tmpl,
        {k.upper(): str(v) for k, v in c.items() if v is not None},
    ) or f"echo 'Executed {stype}'"


def _render_step_lines(
    step: Dict[str, Any],
    branch_cfg: Dict[str, Any],
    pipeline_cfg: Dict[str, Any],
    nexus_base_url: str = "",
    sonar_step_index: int = 0,
) -> List[str]:
    inline_cmds = load_inline_commands()
    stype = step.get("type", "")
    c = step.get("config") or {}
    tmpl = inline_cmds.get(stype, "")
    pub = branch_cfg.get("artifactPublishing") or {}

    if stype in ("TrivyFSScan", "TrivyImageScan"):
        scan_type = c.get("scanType") or ("image" if stype == "TrivyImageScan" else "fs")
        target = c.get("target") or "."
        report = c.get("reportName") or ("trivy-image-report.html" if scan_type == "image" else "trivy-fs-report.html")
        json_report = "trivy-image-report.json" if scan_type == "image" else "trivy-fs-report.json"
        severity = (c.get("severityThreshold") or "").strip()
        sev_flag = f"--severity {severity}" if severity else ""
        exit_code = "--exit-code 1" if c.get("failOnCritical") else ""
        primary_cmd = _render_template(tmpl, {"SCAN_TYPE": scan_type, "REPORT_NAME": report, "TARGET": target})
        json_cmd = f"trivy {scan_type} --format json --output {json_report} {sev_flag} {exit_code} {target}".strip()
        json_cmd = re.sub(r"\s{2,}", " ", json_cmd)
        return [
            "container('trivy') {",
            f"  {_format_sh_line(primary_cmd)}",
            f"  {_format_sh_line(json_cmd)}",
            "}",
            f"archiveArtifacts artifacts: '{_escape_single(json_report)},{_escape_single(report)}', allowEmptyArchive: true",
        ]

    if stype in ("DockerBuildAndTag", "ContainerImageBuild"):
        img_name = c.get("imageName") or pipeline_cfg.get("identifier") or "app-image"
        img_tag = c.get("imageTag") or branch_cfg.get("dockerImageTag") or "${BUILD_NUMBER}"
        dockerfile = (c.get("dockerfilePath") or "Dockerfile").strip()
        context = (c.get("buildContext") or ".").strip()
        all_steps = [
            st_s
            for st in (branch_cfg.get("stages") or pipeline_cfg.get("stages") or [])
            for st_s in (st.get("steps") or [])
            if st_s.get("enabled") is not False
        ]
        has_push = any(s.get("type") == "DockerPush" for s in all_steps)
        if has_push:
            return [f"echo 'Kaniko build configured: {_escape_single(img_name)}:{_escape_single(img_tag)} (dockerfile={_escape_single(dockerfile)}, context={_escape_single(context)}) — executed in Docker Push step'"]
        return [
            "container('kaniko') {",
            f"  sh '/kaniko/executor --dockerfile={_escape_single(dockerfile)} --context={_escape_single(context)} --destination={_escape_single(img_name)}:{_escape_single(img_tag)} --no-push'",
            "}",
        ]

    if stype == "DockerPush":
        cont = (pipeline_cfg.get("multibranchConfig") or {}).get("containerization") or {}
        raw_reg_url = str(c.get("registryUrl") or cont.get("registryUrl") or "docker.io").strip()
        reg_url = raw_reg_url.replace("https://", "").replace("http://", "").rstrip("/")
        custom_repo = (c.get("repository") or "").strip()
        repo = (custom_repo if custom_repo and custom_repo != "myapp" else "") or c.get("imageName") or cont.get("repository") or pipeline_cfg.get("identifier") or "platform/app"
        img_tag = c.get("imageTag") or branch_cfg.get("dockerImageTag") or "${BUILD_NUMBER}"
        cred_id = _normalize_jenkins_credential_id(c.get("credentialsRef") or cont.get("credentialsRef"), "harbor-credentials")
        all_steps = [
            st_s
            for st in (branch_cfg.get("stages") or pipeline_cfg.get("stages") or [])
            for st_s in (st.get("steps") or [])
            if st_s.get("enabled") is not False
        ]
        build_cfg = next(((s.get("config") or {}) for s in all_steps if s.get("type") in ("DockerBuildAndTag", "ContainerImageBuild")), {})
        dockerfile = (c.get("dockerfilePath") or build_cfg.get("dockerfilePath") or "Dockerfile").strip()
        context = (c.get("buildContext") or build_cfg.get("buildContext") or ".").strip()
        target_stage = (c.get("targetStage") or build_cfg.get("targetStage") or "").strip()
        build_cache = c.get("buildCache") or build_cfg.get("buildCache") or "enabled"
        cache_repo = (c.get("cacheRepo") or build_cfg.get("cacheRepo") or "").strip()
        build_args_raw = (c.get("buildArgs") or build_cfg.get("buildArgs") or "").strip()
        full_ref = f"{repo}:{img_tag}" if repo.startswith(reg_url) else f"{reg_url}/{repo}:{img_tag}"
        is_http_insecure = raw_reg_url.lower().startswith("http://") or bool(c.get("insecureRegistry")) or (c.get("useTls") is False)
        kaniko_parts = [
            "/kaniko/executor",
            f"--dockerfile={dockerfile}",
            f"--context={context}",
        ]
        if target_stage:
            kaniko_parts.append(f"--target={target_stage}")
        if build_cache == "no-cache":
            kaniko_parts.append("--no-cache")
        elif build_cache == "cache-from" and cache_repo:
            kaniko_parts.append(f"--cache=true --cache-repo={cache_repo}")
        else:
            kaniko_parts.append("--cache=true")
        if build_args_raw:
            for arg in [a.strip() for a in build_args_raw.split(",") if a.strip()]:
                kaniko_parts.append(f"--build-arg {arg}")
        kaniko_parts.append(f"--destination={full_ref}")
        if is_http_insecure:
            kaniko_parts.append("--insecure")
        kaniko_cmd = " ".join(kaniko_parts)
        return [
            "container('kaniko') {",
            f"  withCredentials([usernamePassword(credentialsId: '{_escape_single(cred_id)}', usernameVariable: 'DOCKER_USER', passwordVariable: 'DOCKER_PASS')]) {{",
            "    sh '''",
            "      mkdir -p /kaniko/.docker",
            "      trap 'rm -f /kaniko/.docker/config.json' EXIT",
            "      AUTH=$(printf '%s:%s' \"$DOCKER_USER\" \"$DOCKER_PASS\" | base64 | tr -d '\\n')",
            f"      printf '{{\"auths\":{{\"%s\":{{\"auth\":\"%s\"}}}}}}\\n' \"{_escape_single(reg_url)}\" \"$AUTH\" > /kaniko/.docker/config.json",
            f"      {_escape_single(kaniko_cmd)}",
            "    '''",
            "  }",
            "}",
        ]

    if stype in ("ManualApproval", "EnvironmentApproval", "DeploymentApproval"):
        return _render_approval_step_lines(
            step=step,
            pipeline_cfg=pipeline_cfg,
            pipeline_id=str(pipeline_cfg.get("id") or ""),
        )

    if stype == "SonarQubeScan":
        cmd = _resolve_inline_command(step, branch_cfg, pipeline_cfg, inline_cmds, nexus_base_url=nexus_base_url)
        runner = c.get("scannerConfig") or "sonar-scanner"
        sh_line = _format_sh_line(cmd)
        if runner == "sonar-scanner":
            inner = [
                "withSonarQubeEnv('sonar-server') {",
                '  withEnv(["PATH+SONAR=${tool \'SonarScanner\'}/bin"]) {',
                f"    {sh_line}",
                "  }",
                "}",
            ]
        else:
            inner = [
                "withSonarQubeEnv('sonar-server') {",
                f"  {sh_line}",
                "}",
            ]
        work_dir = (c.get("workingDirectory") or branch_cfg.get("workingDirectory") or ".").strip()
        if work_dir and work_dir != ".":
            return [f"dir('{_escape_single(work_dir)}') {{", *[f"  {line}" for line in inner], "}"]
        return inner

    if stype == "QualityGate":
        raw_timeout = str(c.get("qualityGateTimeout") or "5m").strip()
        digits = re.match(r"^(\d+)", raw_timeout)
        timeout_mins = int(digits.group(1)) if digits else 5
        abort_pipeline = "false" if c.get("failOnQualityGateError") is False else "true"
        return [
            f"timeout(time: {timeout_mins}, unit: 'MINUTES') {{",
            f"  waitForQualityGate abortPipeline: {abort_pipeline}",
            "}",
        ]

    if stype in (
        "MavenDeployNexus",
        "NodePublish",
        "GradlePublishNexus",
        "PythonPublish",
        "UploadGenericArtifact",
        "DownloadGenericArtifact",
    ):
        raw_cmd = _resolve_inline_command(step, branch_cfg, pipeline_cfg, inline_cmds, nexus_base_url=nexus_base_url)
        cred_id = _normalize_jenkins_credential_id(
            c.get("uploadCredentialsRef") or c.get("repoCredentialsRef") or pub.get("credentialsRef"),
            "nexus-credentials",
        )
        repo_name = re.sub(r'["\r\n]', "", str(c.get("nexusRepo") or pub.get("repositoryName") or "maven-releases")).strip()

        if stype == "MavenDeployNexus":
            raw_settings = (c.get("mavenSettingsXml") or "").strip()
            if not raw_settings or raw_settings in ("settings.xml", "nexus-config"):
                raw_cmd = _build_maven_settings_shell(raw_cmd, repo_name, raw_settings)
        elif "NEXUS_NETRC" in raw_cmd:
            raw_cmd = (
                "NEXUS_NETRC=$(mktemp); trap 'rm -f \"$NEXUS_NETRC\"' EXIT; "
                "printf 'default login %s password %s\n' \"$NEXUS_USER\" \"$NEXUS_PASS\" > \"$NEXUS_NETRC\"; "
                f"{raw_cmd}"
            )

        sh_line = _format_sh_line(raw_cmd)
        if cred_id:
            nexus_lines = [
                f"withCredentials([usernamePassword(credentialsId: '{_escape_single(cred_id)}', usernameVariable: 'NEXUS_USER', passwordVariable: 'NEXUS_PASS')]) {{",
                f"  {sh_line}",
                "}",
            ]
        else:
            nexus_lines = [sh_line]
        work_dir = (c.get("workingDirectory") or branch_cfg.get("workingDirectory") or ".").strip()
        if stype == "PythonPublish":
            if work_dir and work_dir != ".":
                nexus_lines = [f"dir('{_escape_single(work_dir)}') {{", *[f"  {line}" for line in nexus_lines], "}"]
            return ["container('python') {", *[f"  {line}" for line in nexus_lines], "}"]
        return nexus_lines

    raw_cmd = _resolve_inline_command(step, branch_cfg, pipeline_cfg, inline_cmds, nexus_base_url=nexus_base_url)
    sh_line = _format_sh_line(raw_cmd)
    requires_aws = stype in (
        "TerraformInit",
        "TerraformPlan",
        "TerraformApply",
        "TerraformDestroy",
        "CloudFormationValidate",
        "CloudFormationPackage",
        "CloudFormationChangeSet",
        "CloudFormationDeploy",
        "CloudFormationDelete",
    )
    uses_chdir_flag = stype.startswith("Terraform")
    work_dir = "" if uses_chdir_flag else (c.get("workingDirectory") or (branch_cfg.get("workingDirectory") if stype.startswith("Python") else "") or "").strip()
    wrapped: List[str] = [sh_line]
    if work_dir and work_dir != ".":
        wrapped = [f"dir('{_escape_single(work_dir)}') {{", *[f"  {line}" for line in wrapped], "}"]
    if stype.startswith("Python"):
        wrapped = ["container('python') {", *[f"  {line}" for line in wrapped], "}"]
    if requires_aws:
        infra_defs = pipeline_cfg.get("infraAwsDefaults") or (pipeline_cfg.get("multibranchConfig") or {}).get("infraAwsDefaults") or {}
        aws_auth_mode = c.get("awsAuthMode") or branch_cfg.get("awsAuthMode") or infra_defs.get("awsAuthMode") or "jenkins_aws_credentials"
        aws_cred_id = _normalize_jenkins_credential_id(
            c.get("awsCredentialsId")
            or branch_cfg.get("awsCredentialsId")
            or infra_defs.get("awsCredentialsId")
            or c.get("awsConnectorRef")
            or branch_cfg.get("awsConnectorRef")
            or infra_defs.get("awsConnectorRef")
        )
        if aws_auth_mode != "iam_instance_role" and aws_cred_id:
            wrapped = [
                f"withCredentials([[$class: 'AmazonWebServicesCredentialsBinding', credentialsId: '{_escape_single(aws_cred_id)}', accessKeyVariable: 'AWS_ACCESS_KEY_ID', secretKeyVariable: 'AWS_SECRET_ACCESS_KEY']]) {{",
                *[f"  {line}" for line in wrapped],
                "}",
            ]

    return wrapped


def _parse_approval_timeout(cfg: Dict[str, Any]) -> tuple[int, str, int]:
    raw_val = cfg.get("timeoutValue")
    raw_unit = str(cfg.get("timeoutUnit") or "").strip().upper()
    if raw_val is None and cfg.get("timeout"):
        m = re.match(r"^\s*(\d+)\s*([mhdMHD])?", str(cfg.get("timeout")))
        if m:
            raw_val = int(m.group(1))
            u = (m.group(2) or "h").lower()
            raw_unit = "DAYS" if u == "d" else ("MINUTES" if u == "m" else "HOURS")
    try:
        time_val = max(1, int(raw_val if raw_val is not None else 24))
    except Exception:
        time_val = 24
    if raw_unit.startswith("DAY"):
        unit = "DAYS"
        mins = time_val * 1440
    elif raw_unit.startswith("MIN"):
        unit = "MINUTES"
        mins = time_val
    else:
        unit = "HOURS"
        mins = time_val * 60
    return time_val, unit, mins


def _resolve_submitter_list(cfg: Dict[str, Any]) -> str:
    details = cfg.get("approverDetails") or []
    detail_map: Dict[str, str] = {}
    for item in details:
        if isinstance(item, dict):
            j_user = str(item.get("jenkinsUsername") or item.get("jenkins_username") or "").strip()
            if j_user:
                for key in (item.get("userId"), item.get("username"), item.get("name"), item.get("email"), j_user):
                    if key:
                        detail_map[str(key).strip()] = j_user
    out: List[str] = []
    for raw in (cfg.get("approvers") or []):
        token = str(raw or "").strip()
        if not token:
            continue
        mapped = detail_map.get(token)
        if not mapped:
            if token.startswith("usr_"):
                continue
            mapped = re.sub(r"[^a-zA-Z0-9._-]", ".", token.lower()).strip(".")
        if mapped and mapped not in out:
            out.append(mapped)
    return ",".join(out)


def _escape_heredoc_json_text(val: str) -> str:
    cleaned = str(val or "").replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'").replace("\r", " ").replace("\n", " ")
    return cleaned.replace("$", "\\$").replace("`", "\\`")


def _escape_triple_double(val: str) -> str:
    return str(val or "").replace("\\", "\\\\").replace('"""', '\\"\\"\\"')


def _resolve_approval_review_url(access_mode: str, pipeline_id: str, gate_slug: str, for_shell: bool = False) -> str:
    if access_mode == "platform":
        settings = get_settings()
        base = (settings.FRONTEND_URL or settings.PUBLIC_BASE_URL or "").strip().rstrip("/")
        if base and not any(bad in base.lower() for bad in ("localhost", "127.0.0.1", "host.docker.internal")):
            safe_gate = re.sub(r"[^a-zA-Z0-9_-]", "-", gate_slug or "approval")
            if for_shell:
                return f"{base}/executions?pipeline={pipeline_id}&branch=${{BRANCH_NAME:-$TARGET_BRANCH}}&build=$BUILD_NUMBER&gate={safe_gate}"
            return f"{base}/executions?pipeline={pipeline_id}&branch=${{env.BRANCH_NAME ?: env.TARGET_BRANCH}}&build=${{env.BUILD_NUMBER}}&gate={safe_gate}"
    return "${BUILD_URL}input/" if for_shell else "${env.BUILD_URL}input/"


def _render_approval_step_lines(
    step: Dict[str, Any],
    pipeline_cfg: Dict[str, Any],
    pipeline_id: str = "",
) -> List[str]:
    c = step.get("config") or {}
    channel = str(c.get("approvalChannel") or "email").strip().lower()
    if channel not in ("email", "teams", "both"):
        channel = "email"

    approval_name = str(c.get("approvalName") or step.get("name") or "Manual Approval").strip()
    approval_msg = str(c.get("approvalMessage") or f"Approve {approval_name}?").strip()
    access_mode = str(c.get("accessMode") or "native_jenkins").strip().lower()
    time_val, time_unit, _ = _parse_approval_timeout(c)
    submitter = _resolve_submitter_list(c)
    gate_slug = re.sub(r"[^a-z0-9-]+", "-", approval_name.lower()).strip("-") or "approval"
    rejection_strategy = str(c.get("rejectionStrategy") or "Abort").strip()
    timeout_behavior = str(c.get("timeoutBehavior") or "Abort").strip()

    lines: List[str] = []

    if channel in ("email", "both"):
        email_to = str(c.get("emailTo") or "devops-approvers@example.com").strip()
        email_cc = str(c.get("emailCc") or "").strip()
        raw_subject = str(c.get("emailSubject") or f"Approval Required - {approval_name}").strip()
        if "${env.BUILD_NUMBER}" not in raw_subject and "${BUILD_NUMBER}" not in raw_subject:
            subject_expr = f"{_escape_double(raw_subject)} - ${{env.JOB_NAME}} #${{env.BUILD_NUMBER}}"
        else:
            subject_expr = _escape_double(raw_subject)
        email_msg_html = html.escape(str(c.get("emailMessage") or approval_msg)).replace("\n", "<br/>")
        email_review_url = _resolve_approval_review_url(access_mode, pipeline_id, gate_slug, for_shell=False)
        email_args = [
            f"to: '{_escape_single(email_to)}'",
        ]
        if email_cc:
            email_args.append(f"cc: '{_escape_single(email_cc)}'")
        email_args.extend(
            [
                f'subject: "{subject_expr}"',
                "mimeType: 'text/html'",
                f'''body: """
        <p>Pipeline <b>${{env.JOB_NAME}}</b> build <b>#${{env.BUILD_NUMBER}}</b> on branch <b>${{env.BRANCH_NAME ?: env.TARGET_BRANCH}}</b> requires approval.</p>
        <p>{_escape_triple_double(email_msg_html)}</p>
        <p><a href="{email_review_url}">Review and Approve / Reject</a></p>
      """''',
            ]
        )
        lines.extend(
            [
                "catchError(buildResult: null, stageResult: 'UNSTABLE') {",
                "  emailext(",
                *[f"    {arg}{',' if idx < len(email_args) - 1 else ''}" for idx, arg in enumerate(email_args)],
                "  )",
                "}",
            ]
        )

    if channel in ("teams", "both"):
        teams_cred_id = _normalize_jenkins_credential_id(
            c.get("teamsCredentialId") or c.get("teamsConnectorIdentifier") or "teams-webhook-url",
            "teams-webhook-url",
        )
        teams_msg = str(c.get("teamsMessage") or approval_msg).strip()
        teams_review_url = _resolve_approval_review_url(access_mode, pipeline_id, gate_slug, for_shell=True)
        card_json = "\n".join(
            [
                "      {",
                '        "type": "message",',
                '        "attachments": [',
                "          {",
                '            "contentType": "application/vnd.microsoft.card.adaptive",',
                '            "contentUrl": null,',
                '            "content": {',
                '              "\\$schema": "http://adaptivecards.io/schemas/adaptive-card.json",',
                '              "type": "AdaptiveCard",',
                '              "version": "1.4",',
                '              "body": [',
                f'                {{"type": "TextBlock", "text": "Approval Required: {_escape_heredoc_json_text(approval_name)}", "weight": "Bolder", "size": "Medium"}},',
                '                {"type": "TextBlock", "text": "Pipeline: $JOB_NAME | Build #$BUILD_NUMBER | Branch: ${BRANCH_NAME:-$TARGET_BRANCH}", "wrap": true},',
                f'                {{"type": "TextBlock", "text": "{_escape_heredoc_json_text(teams_msg)}", "wrap": true}}',
                "              ],",
                '              "actions": [',
                f'                {{"type": "Action.OpenUrl", "title": "Review and Approve", "url": "{teams_review_url}"}}',
                "              ]",
                "            }",
                "          }",
                "        ]",
                "      }",
            ]
        )
        lines.extend(
            [
                "catchError(buildResult: null, stageResult: 'UNSTABLE') {",
                f"  withCredentials([string(credentialsId: '{_escape_single(teams_cred_id)}', variable: 'TEAMS_WEBHOOK_URL')]) {{",
                "    sh '''",
                "      set +x",
                "      PAYLOAD_FILE=$(mktemp)",
                "      trap 'rm -f \"$PAYLOAD_FILE\"' EXIT",
                '      cat <<EOF > "$PAYLOAD_FILE"',
                card_json,
                "EOF",
                '      curl -fsS -H "Content-Type: application/json" -d @"$PAYLOAD_FILE" "$TEAMS_WEBHOOK_URL"',
                "    '''",
                "  }",
                "}",
            ]
        )

    input_args = [
        f"message: '{_escape_single(approval_msg)}'",
        "ok: 'Approve'",
    ]
    if submitter:
        input_args.append(f"submitter: '{_escape_single(submitter)}'")

    gate_block = [
        f"timeout(time: {time_val}, unit: '{time_unit}') {{",
        "  input(",
        *[f"    {arg}{',' if idx < len(input_args) - 1 else ''}" for idx, arg in enumerate(input_args)],
        "  )",
        "}",
    ]
    if rejection_strategy == "Fail" or timeout_behavior == "Fail":
        lines.extend(
            [
                "script {",
                "  try {",
                *[f"    {gl}" for gl in gate_block],
                "  } catch (err) {",
                "    currentBuild.result = 'FAILURE'",
                "    throw err",
                "  }",
                "}",
            ]
        )
    else:
        lines.extend(gate_block)

    return lines


def generate_jenkinsfile_for_branch(
    pipeline_cfg: Dict[str, Any],
    branch: str,
    version: int = 1,
    nexus_base_url: str = "",
    pipeline_id: str = "",
) -> str:
    if pipeline_id and not pipeline_cfg.get("id"):
        pipeline_cfg = {**pipeline_cfg, "id": pipeline_id}
    generated_map = pipeline_cfg.get("generatedJenkinsfiles") or {}
    if isinstance(generated_map, dict) and branch in generated_map:
        pre_rendered = (generated_map[branch] or {}).get("content")
        if (
            isinstance(pre_rendered, str)
            and "pipeline {" in pre_rendered
            and not any(marker in pre_rendered for marker in _LEGACY_FORBIDDEN_APPROVAL_MARKERS)
        ):
            normalized_pre = _normalize_pre_rendered_jenkinsfile(pre_rendered, nexus_base_url=nexus_base_url)
            validate_jenkinsfile_safety(normalized_pre)
            return normalized_pre

    mb = pipeline_cfg.get("multibranchConfig") or {}
    branch_cfg = (mb.get("branchConfigs") or {}).get(branch) or {}
    stages = branch_cfg.get("stages") or pipeline_cfg.get("stages") or []

    active_steps = [
        st_step
        for st in stages
        for st_step in (st.get("steps") or [])
        if st_step.get("enabled") is not False
    ]
    approval_steps = [
        s
        for s in active_steps
        if s.get("type") in ("ManualApproval", "EnvironmentApproval", "DeploymentApproval")
    ]
    has_non_approval_steps = any(
        s.get("type") not in ("ManualApproval", "EnvironmentApproval", "DeploymentApproval")
        for s in active_steps
    )
    has_python_step = any(str(s.get("type") or "").startswith("Python") for s in active_steps)
    branch_lang = str(branch_cfg.get("language") or "").strip().lower()
    branch_tool = str(branch_cfg.get("buildTool") or "").strip().lower()
    uses_python = has_python_step or branch_lang == "python" or branch_tool in ("pip", "poetry")

    resolved_python_version = ""
    if uses_python:
        dep_step_py = next((s for s in active_steps if s.get("type") == "PythonDependencyInstall"), None)
        explicit_py_step = next(
            (s for s in active_steps if str(s.get("type") or "").startswith("Python") and (s.get("config") or {}).get("pythonVersion")),
            None,
        )
        resolved_python_version = str(
            ((dep_step_py or {}).get("config") or {}).get("pythonVersion")
            or ((explicit_py_step or {}).get("config") or {}).get("pythonVersion")
            or branch_cfg.get("runtimeVersion")
            or "3.12"
        ).strip()
        resolved_python_version = validate_python_version_format(resolved_python_version)

    uses_docker = any(
        st_s.get("enabled") is not False and st_s.get("type") in ("DockerBuildAndTag", "ContainerImageBuild", "DockerPush")
        for st in stages
        for st_s in (st.get("steps") or [])
    )
    if approval_steps and not has_non_approval_steps:
        agent_lines = ["  agent none"]
    elif resolved_python_version:
        py_agent_label = get_python_agent_label(resolved_python_version)
        agent_lines = [
            "  agent {",
            f"    label '{_escape_single(py_agent_label)}'",
            "  }",
        ]
    elif uses_docker:
        agent_lines = [
            "  agent {",
            "    kubernetes {",
            "      yaml '''",
            "apiVersion: v1",
            "kind: Pod",
            "spec:",
            "  containers:",
            "    - name: kaniko",
            "      image: gcr.io/kaniko-project/executor:debug",
            "      command:",
            "        - /busybox/sh",
            "        - -c",
            '        - "mkdir -p /bin && ln -sf /busybox/* /bin/ && while true; do /busybox/sleep 3600; done"',
            "      tty: true",
            "'''",
            "    }",
            "  }",
        ]
    else:
        agent_lines = ["  agent any"]

    approval_total_minutes = sum(_parse_approval_timeout(s.get("config") or {})[2] for s in approval_steps)
    global_timeout_minutes = max(60, approval_total_minutes + 60) if approval_total_minutes > 0 else 60
    uses_maven = any(
        s.get("type") in ("MavenBuild", "MavenDeployNexus")
        or (s.get("type") == "SonarQubeScan" and (s.get("config") or {}).get("scannerConfig") == "maven")
        for s in active_steps
    )
    sonar_step = next(
        (s for s in active_steps if s.get("type") in ("SonarQubeScan", "QualityGate")),
        None,
    )
    uses_sonar = sonar_step is not None
    tools_block = [
        "",
        "  tools {",
        "    maven 'maven3'",
        "  }",
    ] if uses_maven else []

    env_lines: List[str] = [
        f'    PIPELINE_NAME = "{_escape_double(pipeline_cfg.get("name", "pipeline"))}"',
        f'    TARGET_BRANCH = "{_escape_double(branch)}"',
    ]
    seen_env_keys = {"PIPELINE_NAME", "TARGET_BRANCH"}

    for var in [*(pipeline_cfg.get("variables") or []), *(branch_cfg.get("envVariables") or [])]:
        key = str(var.get("key") or "").strip()
        if not key or key in seen_env_keys:
            continue
        seen_env_keys.add(key)
        if var.get("isSecret"):
            secret_id = _normalize_jenkins_credential_id(var.get("value"))
            env_lines.append(f"    {key} = credentials('{_escape_single(secret_id)}')")
        else:
            env_lines.append(f'    {key} = "{_escape_double(str(var.get("value") or ""))}"')

    dep_install_step = next((s for s in active_steps if s.get("type") == "PythonDependencyInstall"), None)
    poetry_step = next(
        (
            s
            for s in active_steps
            if s.get("type") in ("PythonDependencyInstall", "PythonUnitTests", "PythonBuild", "PythonPublish")
            and str((s.get("config") or {}).get("dependencyManager") or "").strip() == "Poetry"
        ),
        None,
    )
    uses_poetry_install = bool(
        dep_install_step and str((dep_install_step.get("config") or {}).get("dependencyManager") or branch_cfg.get("buildTool") or "pip").strip() == "Poetry"
    )
    poetry_ver = str(
        ((dep_install_step or {}).get("config") or {}).get("poetryVersion")
        or ((poetry_step or {}).get("config") or {}).get("poetryVersion")
        or branch_cfg.get("poetryVersion")
        or ""
    ).strip()
    if uses_poetry_install:
        poetry_ver = validate_poetry_version_format(poetry_ver)
    if (uses_poetry_install or (poetry_step and poetry_ver)) and poetry_ver:
        if "POETRY_VERSION" not in seen_env_keys:
            seen_env_keys.add("POETRY_VERSION")
            env_lines.append(f"    POETRY_VERSION = '{_escape_single(poetry_ver)}'")
        if "POETRY_VIRTUALENVS_IN_PROJECT" not in seen_env_keys:
            seen_env_keys.add("POETRY_VIRTUALENVS_IN_PROJECT")
            env_lines.append("    POETRY_VIRTUALENVS_IN_PROJECT = 'true'")
        if "POETRY_NO_INTERACTION" not in seen_env_keys:
            seen_env_keys.add("POETRY_NO_INTERACTION")
            env_lines.append("    POETRY_NO_INTERACTION = '1'")

    if uses_sonar:
        sonar_cred = _normalize_jenkins_credential_id(
            (sonar_step.get("config") or {}).get("credentialsRef"),
            "sonarqube-token",
        )
        if "SONARQUBE_SERVER" not in seen_env_keys:
            env_lines.append('    SONARQUBE_SERVER = "sonar-server"')
        if "SONAR_TOKEN" not in seen_env_keys:
            env_lines.append(f"    SONAR_TOKEN = credentials('{_escape_single(sonar_cred)}')")

    lines: List[str] = [
        "// ============================================================================",
        f"// Auto-Generated Jenkinsfile by DevForge CI/CD SaaS (Config v{version})",
        "// Command Templates: inline-commands.json (Direct Inline CLI Execution)",
        f"// Pipeline: {pipeline_cfg.get('name', 'pipeline')} | Branch: {branch}",
        "// ============================================================================",
        "",
        "pipeline {",
        *agent_lines,
        *tools_block,
        "",
        "  options {",
        "    timestamps()",
        "    disableConcurrentBuilds()",
        f"    timeout(time: {global_timeout_minutes}, unit: 'MINUTES')",
        "  }",
        "",
        "  environment {",
        *env_lines,
        "  }",
        "",
        "  stages {",
    ]

    if not stages:
        lines.extend(
            [
                f"    stage('Build { _escape_single(branch) }') {{",
                "      steps {",
                f"        echo 'Executing pipeline on branch {_escape_single(branch)}'",
                "      }",
                "    }",
            ]
        )
    else:
        sonar_idx = 0
        for st in stages:
            st_name = _escape_single(st.get("name", "Stage"))
            lines.append(f"    stage('{st_name}') {{")
            st_steps = [s for s in (st.get("steps") or []) if s.get("enabled") is not False]
            needs_stage_agent = (
                agent_lines == ["  agent none"]
                and any(
                    s.get("type") in ("ManualApproval", "EnvironmentApproval", "DeploymentApproval")
                    and str((s.get("config") or {}).get("approvalChannel") or "email").strip().lower() in ("teams", "both")
                    for s in st_steps
                )
            )
            if needs_stage_agent:
                lines.append("      agent any")
            st_env = [v for v in (st.get("envVariables") or []) if str(v.get("key") or "").strip()]
            if st_env:
                lines.append("      environment {")
                for v in st_env:
                    key = str(v.get("key") or "").strip()
                    if v.get("isSecret"):
                        secret_id = _normalize_jenkins_credential_id(v.get("value"))
                        lines.append(f"        {key} = credentials('{_escape_single(secret_id)}')")
                    else:
                        lines.append(f"        {key} = '{_escape_single(str(v.get('value') or ''))}'")
                lines.append("      }")
            lines.append("      steps {")
            steps = st.get("steps") or []
            if not steps:
                lines.append(f"        echo 'Stage {st_name} has no configured steps'")
            else:
                for step in steps:
                    step_lines = _render_step_lines(
                        step,
                        branch_cfg,
                        pipeline_cfg,
                        nexus_base_url=nexus_base_url,
                        sonar_step_index=sonar_idx,
                    )
                    if step.get("type") == "SonarQubeScan" and step.get("enabled") is not False:
                        sonar_idx += 1
                    step_env = [v for v in (step.get("envVariables") or []) if str(v.get("key") or "").strip()]
                    if step_env:
                        plain = [v for v in step_env if not v.get("isSecret")]
                        secret = [v for v in step_env if v.get("isSecret")]
                        if plain:
                            pairs = ", ".join(
                                f"'{_escape_single(str(v['key']).strip())}={_escape_single(str(v.get('value') or ''))}'"
                                for v in plain
                            )
                            step_lines = [f"withEnv([{pairs}]) {{", *[f"  {sl}" for sl in step_lines], "}"]
                        if secret:
                            bindings = ", ".join(
                                f"string(credentialsId: '{_escape_single(_normalize_jenkins_credential_id(v.get('value')))}', variable: '{_escape_single(str(v['key']).strip())}')"
                                for v in secret
                            )
                            step_lines = [f"withCredentials([{bindings}]) {{", *[f"  {sl}" for sl in step_lines], "}"]
                    for sl in step_lines:
                        lines.append(f"        {sl}")
            lines.append("      }")
            lines.append("    }")

    lines.extend(
        [
            "  }",
            "",
            "  post {",
            "    always {",
            f'      echo "Completed {_escape_double(pipeline_cfg.get("name", "pipeline"))} on {_escape_double(branch)}"',
            "    }",
            "  }",
            "}",
        ]
    )

    rendered = "\n".join(lines)
    rendered = re.sub(r"^[ \t]+EOF$", "EOF", rendered, flags=re.MULTILINE)
    rendered = _rewrite_placeholder_nexus_urls(rendered, nexus_base_url)
    validate_jenkinsfile_safety(rendered)
    return rendered


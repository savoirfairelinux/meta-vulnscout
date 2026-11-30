# Vulnscout class variables for Yocto Project
VULNSCOUT_ROOT_DIR ?= "${TOPDIR}/.."
VULNSCOUT_BASE_DIR ?= "${VULNSCOUT_ROOT_DIR}/.vulnscout"
VULNSCOUT_DEPLOY_DIR ?= "${VULNSCOUT_BASE_DIR}/${IMAGE_BASENAME}${IMAGE_MACHINE_SUFFIX}"
VULNSCOUT_CACHE_DIR ?= "${VULNSCOUT_BASE_DIR}/cache"
VULNSCOUT_CUSTOM_TEMPLATES_DIR ?= "${VULNSCOUT_BASE_DIR}/custom_templates"
VULNSCOUT_CONFIG_FILE ?= "${VULNSCOUT_CACHE_DIR}/config.env"

# Vulnscout parameters for the scan, report and export configuration
VULNSCOUT_VARIANT ?= "${DISTRO}_${MACHINE}_${IMAGE_BASENAME}"
VULNSCOUT_PROJECT ?= "default"
VULNSCOUT_EXPORT ?= "cdx openvex spdx"
VULNSCOUT_EXPORT_CUSTOM ?= "custom-data custom-openvex context"
VULNSCOUT_IMPORT_CONTEXT_FILE ?= ""
VULNSCOUT_REPORT ?= "summary.adoc"
VULNSCOUT_SCANNERS ?= "all"

# Set to 0 to not require the image SBOM and CVE-Check files in the setup
VULNSCOUT_CHECK_REQUIREMENTS ?= "1"

# Parameters of the AI assessment and review (the AI provider is configured in
# the VulnScout config file, see the README)
VULNSCOUT_CVES ?= ""
VULNSCOUT_REVIEW_ASSESSMENT_IDS ?= ""
VULNSCOUT_REVIEW_RE_REVIEW ?= "0"
VULNSCOUT_AI_MODEL ?= ""
VULNSCOUT_AI_TIMEOUT ?= ""
VULNSCOUT_AI_DRY_RUN ?= "0"

# Host folders attached read-only to the AI context of the image, as
# alias=path pairs. By default the build directory and the layers. Add other
# folders with VULNSCOUT_AI_CONTEXT:append = " docs=/path/to/docs", or set it
# to an empty value to attach nothing
VULNSCOUT_AI_CONTEXT ?= "build=${TOPDIR} layers=${@vulnscout_layers_dir(d)}"
# Folders attached only to the variant of the image, for example with
# VULNSCOUT_AI_CONTEXT_VARIANT:pn-my-image = "docs=/path/to/docs". The aliases
# must differ from the ones of VULNSCOUT_AI_CONTEXT
VULNSCOUT_AI_CONTEXT_VARIANT ?= ""
VULNSCOUT_AI_CONTEXT_HELPER_DIR ?= "${VULNSCOUT_BASE_DIR}/host-helper"
VULNSCOUT_AI_CONTEXT_SNAPSHOT_MIB ?= "512"

# Repo and version of vulnscout to use
VULNSCOUT_IMAGE_VERSION ?= "v0.26"
VULNSCOUT_IMAGE ?= "docker.io/sflinux/vulnscout"

# Container engine command: "docker" or "podman"
VULNSCOUT_CONTAINER_ENGINE ?= "docker"

# Set to "1" to work offline: no AI context, and the AI tasks are refused
VULNSCOUT_OFFLINE ?= "0"
VULNSCOUT_BIND_ADDRESS ?= "127.0.0.1"

# Variables for the vulnscout configuration
VULNSCOUT_ENV_VERBOSE_MODE ?= "false"
VULNSCOUT_ENV_FLASK_RUN_PORT ?= "7275"
VULNSCOUT_ENV_FLASK_RUN_HOST ?= "0.0.0.0"
VULNSCOUT_ENV_IGNORE_PARSING_ERRORS ?= 'false'
VULNSCOUT_MATCH_CONDITION ?= ""
VULNSCOUT_FILTER ?= ""

# Variable for the Vulnerabilities files
SPDX_3_PATH = "${DEPLOY_DIR_IMAGE}/${IMAGE_LINK_NAME}.spdx.json"
SPDX_2_PATH = "${DEPLOY_DIR_IMAGE}/${IMAGE_LINK_NAME}.spdx.tar.zst"
CVE_CHECK_PATH = "${DEPLOY_DIR_IMAGE}/${IMAGE_LINK_NAME}.json"
SCOUTED_CVE_CHECK_PATH = "${DEPLOY_DIR_IMAGE}/${IMAGE_LINK_NAME}.scouted.json"

python __anonymous() {
    if bb.data.inherits_class("sbom-cve-check", d):
        bb.build.addtask("do_setup_vulnscout", None, "do_sbom_cve_check", d)
    elif bb.data.inherits_class("create-spdx-2.2", d):
        bb.build.addtask("do_setup_vulnscout", None, "do_image_complete", d)
    elif bb.data.inherits_class("create-spdx-3.0", d):
        bb.build.addtask("do_setup_vulnscout", None, "do_create_image_sbom_spdx", d)
    else:
        bb.fatal("Neither create-spdx, nor create-spdx-3.0, nor create-spdx-2.2 class is inherited, please inherit one of these classes in your distro config or local.conf.")
}

# Helper function to check if Vulnscout required files are present on the host
check_vulnscout_requirements() {
    # Check the CVE-Check already exist
    if ${@bb.utils.contains('INHERIT', 'cve-check', 'true', 'false', d)}; then
        if ${@'true' if d.getVarFlag('do_image_improve_kernel_cve_report', 'task') else 'false'}; then
            if [ ! -e "${SCOUTED_CVE_CHECK_PATH}" ]; then
                bbfatal "Scouted CVE-Check file not found at ${SCOUTED_CVE_CHECK_PATH}. Please rebuild the image."
            fi
        elif [ ! -e "${CVE_CHECK_PATH}" ]; then
            bbfatal "CVE-Check file not found at ${CVE_CHECK_PATH}. Please enable 'cve-check' in INHERIT to generate it and rebuild the image."
        fi
    fi

    # Check the SPDX-2.2 or SPDX-3.0 files already exist based on INHERIT
    if ${@'true' if bb.data.inherits_class("create-spdx-3.0", d) else 'false'}; then
        if [ ! -e "${SPDX_3_PATH}" ]; then
            bbfatal "SPDX-3.0 file not found at ${SPDX_3_PATH}. Please rebuild the image."
        fi
    elif ${@'true' if bb.data.inherits_class("create-spdx-2.2", d) else 'false'}; then
        if [ ! -e "${SPDX_2_PATH}" ]; then
            bbfatal "SPDX-2.2 file not found at ${SPDX_2_PATH}. Please rebuild the image."
        fi
    fi
}

do_setup_vulnscout() {
    if [ "${VULNSCOUT_CHECK_REQUIREMENTS}" = "1" ]; then
        check_vulnscout_requirements
    fi

    # Create an output directory for vulnscout configuration
    mkdir -p ${VULNSCOUT_DEPLOY_DIR}

    if [ ! -e "${VULNSCOUT_BASE_DIR}/.gitignore" ]; then
        cat > "${VULNSCOUT_BASE_DIR}/.gitignore" <<EOF
cache/
EOF
    fi

    # Prefer host binaries: the native sysroot ships a non-setuid newuidmap
    # that breaks rootless podman
    export PATH="/usr/bin:/usr/sbin:$PATH"
    # BitBake sets a temporary HOME; Podman stores its images under the real one
    if [ "${VULNSCOUT_CONTAINER_ENGINE}" = "podman" ]; then
        real_home=$(getent passwd "$(id -u)" | cut -d: -f6)
        [ -n "$real_home" ] && export HOME="$real_home"
    fi

    # Rootless podman: older containers chowned the cache to a subordinate
    # UID. Give it back to the host user so the config can be edited.
    rootless_podman=false
    if [ "${VULNSCOUT_CONTAINER_ENGINE}" = "podman" ] && \
       [ "$(podman info --format '{{.Host.Security.Rootless}}' 2>/dev/null)" = "true" ]; then
        rootless_podman=true
        if [ -d "${VULNSCOUT_CACHE_DIR}" ] && \
           { [ ! -w "${VULNSCOUT_CACHE_DIR}" ] || { [ -e "${VULNSCOUT_CONFIG_FILE}" ] && [ ! -r "${VULNSCOUT_CONFIG_FILE}" ]; }; }; then
            bbplain "Restoring host ownership of ${VULNSCOUT_CACHE_DIR}..."
            podman unshare chown -R 0:0 "${VULNSCOUT_CACHE_DIR}" || \
                bbfatal "Error: cannot restore host ownership of ${VULNSCOUT_CACHE_DIR}."
        fi
    fi

    #  Populate the config file
    if [ ! -f "${VULNSCOUT_CONFIG_FILE}" ]; then
    mkdir -p "${VULNSCOUT_CACHE_DIR}"
    cat > ${VULNSCOUT_CONFIG_FILE} <<EOF
FLASK_RUN_PORT=${VULNSCOUT_ENV_FLASK_RUN_PORT}
FLASK_RUN_HOST=${VULNSCOUT_ENV_FLASK_RUN_HOST}
IGNORE_PARSING_ERRORS=${VULNSCOUT_ENV_IGNORE_PARSING_ERRORS}
VERBOSE_MODE=${VULNSCOUT_ENV_VERBOSE_MODE}
USER_UID=$(id -u)
USER_GID=$(id -g)
EOF
        echo "Created default config at ${VULNSCOUT_CONFIG_FILE}"

    else
        # For each parameter, only update the config file if the value differs from the variable
        for entry in \
            "FLASK_RUN_PORT:${VULNSCOUT_ENV_FLASK_RUN_PORT}" \
            "FLASK_RUN_HOST:${VULNSCOUT_ENV_FLASK_RUN_HOST}" \
            "IGNORE_PARSING_ERRORS:${VULNSCOUT_ENV_IGNORE_PARSING_ERRORS}" \
            "VERBOSE_MODE:${VULNSCOUT_ENV_VERBOSE_MODE}"; do
            key="${entry%%:*}"
            var_value="${entry#*:}"
            current_value=$(grep "^${key}=" "${VULNSCOUT_CONFIG_FILE}" | cut -d= -f2-)
            if [ "$current_value" != "$var_value" ]; then
                sed -i "s|^${key}=.*|${key}=${var_value}|" "${VULNSCOUT_CONFIG_FILE}"
            fi
        done

    fi

    if ! command -v ${VULNSCOUT_CONTAINER_ENGINE} >/dev/null 2>&1; then
        bbfatal "Error: '${VULNSCOUT_CONTAINER_ENGINE}' was not found. Install Docker or Podman, or set VULNSCOUT_CONTAINER_ENGINE to the right command."
    fi
    engine_err=$(${VULNSCOUT_CONTAINER_ENGINE} info 2>&1 >/dev/null) || {
        case "$engine_err" in
            *"permission denied"*)
                bbfatal "Error: permission denied while connecting to '${VULNSCOUT_CONTAINER_ENGINE}'. For Docker, add your user to the 'docker' group (sudo usermod -aG docker \$USER, then re-login). Details: $engine_err" ;;
            *)
                bbfatal "Error: '${VULNSCOUT_CONTAINER_ENGINE}' is not usable. Is the daemon/socket running? Details: $engine_err" ;;
        esac
    }

    counter=0
    while [ $counter -lt 5 ]; do
        containers=$(${VULNSCOUT_CONTAINER_ENGINE} ps -a --filter 'name=^vulnscout$' --format '{{.ID}}')
        if [ -z "$containers" ]; then
            docker_check_image=$(${VULNSCOUT_CONTAINER_ENGINE} images -q "${VULNSCOUT_IMAGE}:${VULNSCOUT_IMAGE_VERSION}")
            if [ -z "$docker_check_image" ]; then
                bbplain "Pulling vulnscout image ${VULNSCOUT_IMAGE}:${VULNSCOUT_IMAGE_VERSION} from DockerHub..."
                if ! ${VULNSCOUT_CONTAINER_ENGINE} pull "${VULNSCOUT_IMAGE}:${VULNSCOUT_IMAGE_VERSION}"; then
                    bbfatal "Error: failed to pull the vulnscout image. Please check your Docker setup."
                fi
            fi
            bbplain "No vulnscout container running, creating..."
            # Rootless podman: container root must be the host user, or the
            # files written in the cache belong to an unusable subordinate UID
            userns_args=""
            if $rootless_podman; then
                userns_args="--userns=keep-id:uid=0,gid=0 --user=0:0 -e VULNSCOUT_ROOTLESS_PODMAN=true"
            fi
            # The AI agent chat is only enabled for a port published on the
            # loopback address, which the marker tmpfs tells to the container
            publish_args="-p ${VULNSCOUT_BIND_ADDRESS}:7275:7275"
            case "${VULNSCOUT_BIND_ADDRESS}" in
                127.*) publish_args="$publish_args --tmpfs /run/vulnscout-loopback-published:ro,size=4k" ;;
            esac
            ${VULNSCOUT_CONTAINER_ENGINE} run -d --name vulnscout \
                $userns_args \
                $publish_args \
                --env-file "${VULNSCOUT_CONFIG_FILE}" \
                -v "${VULNSCOUT_CACHE_DIR}":/cache/vulnscout \
                -v "${VULNSCOUT_DEPLOY_DIR}":/scan/outputs \
                -v "${VULNSCOUT_CONFIG_FILE}":/etc/vulnscout/config.env \
                "${VULNSCOUT_IMAGE}:${VULNSCOUT_IMAGE_VERSION}" daemon
            # Wait for the container process to be ready to accept exec calls
            retries=15
            until ${VULNSCOUT_CONTAINER_ENGINE} exec vulnscout true 2>/dev/null; do
                retries=$(expr "$retries" - 1) || true
                if [ "$retries" -le 0 ]; then
                    bbfatal "Error: container failed to start. Check '${VULNSCOUT_CONTAINER_ENGINE} logs vulnscout'."
                fi
                sleep 1
            done
            break
        else
            mounted_cache=$(${VULNSCOUT_CONTAINER_ENGINE} inspect vulnscout --format '{{range .Mounts}}{{if eq .Destination "/cache/vulnscout"}}{{.Source}}{{end}}{{end}}')
            mounted_outputs=$(${VULNSCOUT_CONTAINER_ENGINE} inspect vulnscout --format '{{range .Mounts}}{{if eq .Destination "/scan/outputs"}}{{.Source}}{{end}}{{end}}')
            mounted_config=$(${VULNSCOUT_CONTAINER_ENGINE} inspect vulnscout --format '{{range .Mounts}}{{if eq .Destination "/etc/vulnscout/config.env"}}{{.Source}}{{end}}{{end}}')
            stale_userns=false
            if $rootless_podman && ! podman inspect vulnscout --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -q '^VULNSCOUT_ROOTLESS_PODMAN=true$'; then
                stale_userns=true
            fi
            if $stale_userns || [ "$mounted_cache" != "${VULNSCOUT_CACHE_DIR}" ] || \
               [ "$mounted_outputs" != "${VULNSCOUT_DEPLOY_DIR}" ] || \
               [ "$mounted_config" != "${VULNSCOUT_CONFIG_FILE}" ]; then
                bbplain "The existing vulnscout container uses data from another build; recreating it with the current VulnScout directories..."
                counter=$(expr "$counter" + 1)
                if ! ${VULNSCOUT_CONTAINER_ENGINE} rm -f "$containers"; then
                    bbfatal "Error: failed to replace the vulnscout container with the current build configuration."
                fi
                continue
            fi

            # Check if the container is running, if not start it
            docker_status=$(${VULNSCOUT_CONTAINER_ENGINE} inspect vulnscout --format '{{.State.Status}}')
            if [ "$docker_status" != "running" ]; then
                bbplain "Vulnscout container exists but is not running, starting..."
                ${VULNSCOUT_CONTAINER_ENGINE} start vulnscout
                # Wait for the container process to be ready to accept exec calls
                retries=15
                until ${VULNSCOUT_CONTAINER_ENGINE} exec vulnscout true 2>/dev/null; do
                    retries=$(expr "$retries" - 1) || true
                    if [ "$retries" -le 0 ]; then
                        bbfatal "Error: container failed to start. Check '${VULNSCOUT_CONTAINER_ENGINE} logs vulnscout'."
                    fi
                    sleep 1
                done
                break
            fi
            docker_version=$(${VULNSCOUT_CONTAINER_ENGINE} exec vulnscout /scan/src/entrypoint.sh --version)
            if [ "$docker_version" != "${VULNSCOUT_IMAGE_VERSION}" ]; then
                bbplain "A vulnscout container is already running but with an outdated version ($docker_version). Removing it and creating a new one with version ${VULNSCOUT_IMAGE_VERSION}..."
                counter=$(expr "$counter" + 1)
                if ! ${VULNSCOUT_CONTAINER_ENGINE} rm -f "$containers"; then
                    bbfatal "Error: failed to remove existing container with outdated version. Please remove the container named 'vulnscout' and try again."
                fi
            else
                break
            fi
        fi
    done

    if [ $counter -ge 5 ]; then
        bbfatal "Error: failed to create a vulnscout container. Please check your Docker setup and try again."
    fi

    bbplain "Vulnscout Setup Succeed: Docker Env file set at ${VULNSCOUT_CONFIG_FILE}"

}
do_setup_vulnscout[nostamp] = "1"
# All images share the single "vulnscout" container, so serialize the tasks
do_setup_vulnscout[lockfiles] = "${TMPDIR}/vulnscout-container.lock"
# Podman needs network access (rootless userns and image pull); BitBake
# isolates tasks otherwise. Docker talks to its daemon and does not.
do_setup_vulnscout[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' else ''}"
do_setup_vulnscout[doc] = "Configure the env file and create a new container"

do_stop_vulnscout() {
    export PATH="/usr/bin:/usr/sbin:$PATH"
    # BitBake sets a temporary HOME; Podman stores its images under the real one
    if [ "${VULNSCOUT_CONTAINER_ENGINE}" = "podman" ]; then
        real_home=$(getent passwd "$(id -u)" | cut -d: -f6)
        [ -n "$real_home" ] && export HOME="$real_home"
    fi
    docker_status=$(${VULNSCOUT_CONTAINER_ENGINE} inspect vulnscout --format '{{.State.Status}}' 2>/dev/null || true)
    if [ "$docker_status" = "running" ]; then
        bbplain "Stopping Vulnscout container..."
        if ! ${VULNSCOUT_CONTAINER_ENGINE} stop vulnscout >/dev/null; then
            bbfatal "Error: failed to stop the vulnscout container."
        fi
    fi
}
do_stop_vulnscout[nostamp] = "1"
do_stop_vulnscout[lockfiles] = "${TMPDIR}/vulnscout-container.lock"
do_stop_vulnscout[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' else ''}"
do_stop_vulnscout[doc] = "Stop the VulnScout Docker container after a VulnScout task"
addtask stop_vulnscout after do_setup_vulnscout

# Helper function to get the container engine command
def container_engine(d):
    import os
    # Use host binaries first: the native sysroot ships a non-setuid
    # newuidmap that breaks rootless podman
    os.environ["PATH"] = "/usr/bin:/usr/sbin:" + os.environ.get("PATH", "")
    engine = d.getVar("VULNSCOUT_CONTAINER_ENGINE")
    if engine == "podman":
        import pwd
        os.environ["HOME"] = pwd.getpwuid(os.getuid()).pw_dir
    return engine

# Helper function to find files in a directory and its subdirectories based on a pattern
def find_all(name, path):
    import os
    import fnmatch
    result = []
    for root, dirs, files in os.walk(path):
        for filename in files:
            if fnmatch.fnmatch(filename, f"*{name}*"):
                result.append(os.path.join(root, filename))
    return result

# Helper function to copy the SPDX and CVE-Check files to the container
# Returns the in-container path of the SPDX file and, if it exists, of the
# CVE-Check file (None otherwise)
def copy_sbom_files_to_container(d):
    engine = container_engine(d)
    import subprocess
    import os

    # Retrieve paths for SPDX and CVE-Check files
    spdx_3_path = d.getVar("SPDX_3_PATH")
    spdx_2_path = d.getVar("SPDX_2_PATH")
    cve_check_path = d.getVar("CVE_CHECK_PATH")
    scouted_cve_check_path = d.getVar("SCOUTED_CVE_CHECK_PATH")

    # Determine which SPDX file to use based on INHERIT
    if bb.data.inherits_class("create-spdx-3.0", d):
        spdx_used_path = spdx_3_path
    else:
        spdx_used_path = spdx_2_path

    spdx_real_path = os.path.realpath(spdx_used_path)

    # Determine which CVE-Check file to use
    if os.path.exists(scouted_cve_check_path):
        cve_check_used_path = scouted_cve_check_path
    else:
        cve_check_used_path = cve_check_path

    cve_check_real_path = os.path.realpath(cve_check_used_path)

    # Copy the SPDX into the container
    subprocess.run([engine, 'cp', spdx_real_path, 'vulnscout:/tmp/'], check=True)
    spdx_in_container = f"/tmp/{os.path.basename(spdx_real_path)}"

    # Copy the CVE-Check into the container if it exists
    cve_check_in_container = None
    if os.path.exists(cve_check_real_path):
        subprocess.run([engine, 'cp', cve_check_real_path, 'vulnscout:/tmp/'], check=True)
        cve_check_in_container = f"/tmp/{os.path.basename(cve_check_real_path)}"

    return spdx_in_container, cve_check_in_container

# Helper function to copy reports templates in the container
# If there is not templates on the host, it try anyway
# they may be already present in the container
def copy_reports_to_container(d, reports, folder):
    engine = container_engine(d)
    import subprocess
    import os

    cmd = []

    # Retrieve the templates specified
    templates = []
    for report in reports:
        templates.extend(find_all(report, folder))

    # Copy the templates specified in the container
    for template in templates:
        subprocess.run([engine, 'cp', template, 'vulnscout:/tmp/'], check=True)
        template_in_container = f"/tmp/{os.path.basename(template)}"
        cmd += ['--report', template_in_container]
    # If no template on the host, try the report on the container
    if not templates:
        for report in reports:
            cmd += ['--report', report]
    return cmd

# Host variables read by env("NAME") in the custom templates are passed to the
# container as VULNSCOUT_TPL_NAME.
def template_env(d, reports, folder):
    import os
    import re

    env = {}
    for report in reports:
        for template in find_all(report, folder):
            with open(template, errors='replace') as f:
                names = re.findall(r'env\(\s*["\']([A-Za-z_][A-Za-z0-9_]*)["\']', f.read())
            for name in names:
                value = os.environ.get(name) or d.getVar(name)
                if value:
                    env['VULNSCOUT_TPL_' + name] = value
    return env

def print_generated_files(files, deploy_dir):
    generated_files = []
    for file in files:
        generated_files.extend(find_all(file, deploy_dir))
    for file in generated_files:
        bb.plain(f"Generated file: {file}")

# Helper function to check if the Vulnscout Flask port is already in use
def check_vulnscout_port(d, port):
    engine = container_engine(d)
    import subprocess

    port_check = subprocess.run(
        [engine, 'exec', 'vulnscout', 'python3', '-c',
         f'import socket; s=socket.socket(); s.settimeout(1); print("in_use" if s.connect_ex(("localhost", {port})) == 0 else "free"); s.close()'],
        capture_output=True, text=True
    )
    if port_check.returncode == 0 and 'in_use' in port_check.stdout:
        bb.warn(f"VulnScout is already serving on port {port} inside the container. "
                f"The web interface may already be accessible at http://localhost:{port}. "
                f"Close the existing session before launching a new one.")
    return False

# Setup the container for the tasks working on the stored data: they do not
# need the SBOM and CVE-Check files of the image
def vulnscout_setup(d):
    d.setVar("VULNSCOUT_CHECK_REQUIREMENTS", "0")
    bb.build.exec_func("do_setup_vulnscout", d)

# Helper function to run an entrypoint command in the container.
# The output is printed in the BitBake log and the exit code is returned.
def run_vulnscout(d, args, env=None):
    import subprocess

    engine = container_engine(d)
    env_args = []
    for name, value in (env or {}).items():
        env_args += ['-e', f'{name}={value}']
    cmd = [engine, 'exec'] + env_args + ['vulnscout', '/scan/src/entrypoint.sh'] + args
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    with process.stdout:
        for line in process.stdout:
            bb.plain(line.rstrip())
    return process.wait()

# Same as run_vulnscout, but any non-zero exit code is fatal
def run_vulnscout_or_fail(d, command, args):
    exit_code = run_vulnscout(d, args)
    if exit_code != 0:
        bb.fatal(f"vulnscout {command} failed with exit code {exit_code}.")

# Common parent directory of the layers
def vulnscout_layers_dir(d):
    import os
    layers = [os.path.realpath(layer) for layer in (d.getVar("BBLAYERS") or "").split()]
    if not layers:
        return ""
    common = os.path.commonpath(layers)
    return common if common != "/" else ""

# Run a command of the container engine and return its output, or None on failure
def vulnscout_engine_output(d, args, **kwargs):
    import subprocess
    result = subprocess.run([container_engine(d)] + args, capture_output=True, text=True, **kwargs)
    return result.stdout.strip() if result.returncode == 0 else None

# Whether the VulnScout image provides the ai-context command
def vulnscout_ai_context_supported(d):
    import subprocess
    check = subprocess.run([container_engine(d), 'exec', 'vulnscout', 'grep', '-q', 'ai-context-attach',
                            '/scan/src/entrypoint.sh'], capture_output=True)
    return check.returncode == 0

# Parse a variable such as VULNSCOUT_AI_CONTEXT in alias=path pairs, with the existing folders only
def vulnscout_ai_context_pairs(d, name="VULNSCOUT_AI_CONTEXT"):
    import os
    pairs = []
    for entry in (d.getVar(name) or "").split():
        alias, separator, path = entry.partition("=")
        if not separator or not alias or not path:
            raise RuntimeError(f"Invalid {name} entry '{entry}': expected alias=path.")
        if not os.path.isdir(path):
            bb.warn(f"AI context folder '{alias}' not found, skipping: {path}")
            continue
        pairs.append((alias, os.path.realpath(path)))
    return pairs

# Wait until a process has exited, returns False when the timeout expires
def vulnscout_wait_pid_exit(pid, timeout):
    import os
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except OSError:
            return True
        time.sleep(0.1)
    return False

# Start the host helper serving the attached folders. It is an unprivileged
# process run as the current user, listening on a socket of the cache directory
def vulnscout_ai_context_helper_start(d):
    import os
    import shutil
    import signal
    import subprocess
    import time

    engine = container_engine(d)
    state_dir = d.getVar("VULNSCOUT_AI_CONTEXT_HELPER_DIR")
    socket_path = os.path.join(d.getVar("VULNSCOUT_CACHE_DIR"), "host-helper", "helper.sock")
    pid_file = os.path.join(state_dir, "helper.pid")
    snapshot_mib = d.getVar("VULNSCOUT_AI_CONTEXT_SNAPSHOT_MIB")

    old_umask = os.umask(0o077)
    os.makedirs(state_dir, exist_ok=True)
    os.umask(old_umask)
    os.chmod(state_dir, 0o700)

    image = f'{d.getVar("VULNSCOUT_IMAGE")}:{d.getVar("VULNSCOUT_IMAGE_VERSION")}'
    image_id = vulnscout_engine_output(d, ['image', 'inspect', image, '--format', '{{.Id}}'])
    if not image_id:
        raise RuntimeError(f"Cannot identify the VulnScout image {image}.")
    image_id = image_id.replace("sha256:", "")

    script = os.path.join(state_dir, f"host_mount_helper-{image_id}.py")
    if not os.path.isfile(script):
        content = subprocess.run([engine, 'run', '--rm', '--entrypoint', 'cat', image_id,
                                  '/scan/src/helpers/host_mount_helper.py'], capture_output=True)
        if content.returncode != 0 or not content.stdout:
            raise RuntimeError(f"Cannot extract the host folder helper from {image}: it needs VulnScout v0.26 or later.")
        with open(script + ".tmp", "wb") as helper:
            helper.write(content.stdout)
        os.replace(script + ".tmp", script)

    # With SELinux, the socket must carry the label of the container
    label = ""
    if os.path.exists("/sys/fs/selinux/enforce"):
        label = vulnscout_engine_output(d, ['inspect', 'vulnscout', '--format', '{{.ProcessLabel}}']) or ""
    engine_path = shutil.which(engine)
    # The helper must run in the host user namespace to recognise the root of
    # the container, so it is restarted when started in another one
    with open("/proc/self/uid_map") as f:
        userns = f.read().split()
    identity = f"{os.path.basename(script)}|{label}|{engine_path}|{socket_path}|{snapshot_mib}|{'-'.join(userns)}"
    identity_file = os.path.join(state_dir, "image.active")

    def helper_pid():
        try:
            with open(pid_file) as f:
                pid = int(f.read().strip())
            os.kill(pid, 0)
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                return pid if b"host_mount_helper" in f.read() else None
        except (OSError, ValueError):
            return None

    def read_identity():
        try:
            with open(identity_file) as f:
                return f.read().strip()
        except OSError:
            return ""

    pid = helper_pid()
    if pid and os.path.exists(socket_path) and read_identity() == identity:
        return
    if pid:
        os.kill(pid, signal.SIGTERM)
        vulnscout_wait_pid_exit(pid, 10)

    command = ['python3', '-I', script, 'serve', '--daemon', '--socket', socket_path,
               '--state-dir', state_dir, '--pid-file', pid_file, '--engine', engine_path,
               '--image', image_id, '--snapshot-mib', snapshot_mib,
               '--log-file', os.path.join(state_dir, "helper.log")]
    if label:
        command += ['--socket-label', label]
    started = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if started.returncode != 0:
        raise RuntimeError(f"The host folder helper did not start: {started.stderr.strip()}")

    for _ in range(50):
        if helper_pid() and os.path.exists(socket_path):
            break
        time.sleep(0.1)
    else:
        raise RuntimeError(f"The host folder helper did not start, see {state_dir}/helper.log.")
    with open(identity_file, "w") as f:
        f.write(identity + "\n")

# Stop the host helper
def vulnscout_ai_context_helper_stop(d):
    import os
    import signal

    pid_file = os.path.join(d.getVar("VULNSCOUT_AI_CONTEXT_HELPER_DIR"), "helper.pid")
    try:
        with open(pid_file) as f:
            pid = int(f.read().strip())
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            is_helper = b"host_mount_helper" in f.read()
    except (OSError, ValueError):
        bb.plain("The host folder helper is not running.")
        return
    if not is_helper:
        bb.plain("The host folder helper is not running.")
        return
    os.kill(pid, signal.SIGTERM)
    if not vulnscout_wait_pid_exit(pid, 60):
        raise RuntimeError("The host folder helper has not stopped.")
    bb.plain("Host folder helper stopped.")

# Folders attached to a variant: the shared ones, and the ones of the image for its own variant
def vulnscout_ai_context_variant_pairs(d, variant):
    pairs = vulnscout_ai_context_pairs(d)
    if variant == d.getVar("VULNSCOUT_VARIANT"):
        own = vulnscout_ai_context_pairs(d, "VULNSCOUT_AI_CONTEXT_VARIANT")
        shared = {alias for alias, _ in pairs}
        for alias, _ in own:
            if alias in shared:
                raise RuntimeError(f"The alias '{alias}' of VULNSCOUT_AI_CONTEXT_VARIANT is already used by VULNSCOUT_AI_CONTEXT.")
        pairs += own
    return pairs

# (id, name) of every variant of the project, the AI context is shared by all of them
def vulnscout_project_variants(d):
    import json
    import subprocess

    project = d.getVar("VULNSCOUT_PROJECT")
    listing = subprocess.run([container_engine(d), 'exec', 'vulnscout', '/scan/src/entrypoint.sh',
                              '--list-projects', '--json'], capture_output=True, text=True)
    if listing.returncode != 0:
        raise RuntimeError(f"Cannot list the variants of the project, run vulnscout_add first: {listing.stdout.strip()} {listing.stderr.strip()}")
    variants = [(v["id"], v["name"]) for p in json.loads(listing.stdout) if p["name"] == project for v in p["variants"]]
    if not variants:
        raise RuntimeError(f"The project {project} has no variant, run vulnscout_add first.")
    return variants

# Run a command on every variant of the project, then fail if it failed on any of them.
# args(variant) gives the arguments of the variant, nothing to skip it
def vulnscout_ai_context_run_on_variants(d, command, args):
    try:
        variants = vulnscout_project_variants(d)
    except RuntimeError as error:
        bb.fatal(str(error))
    failed = [variant for _, variant in variants
              if args(variant) and run_vulnscout(d, ['--project', d.getVar("VULNSCOUT_PROJECT"), '--variant', variant] + args(variant)) != 0]
    if failed:
        bb.fatal(f"vulnscout {command} failed for the variants: {', '.join(failed)}.")

# Attach the folders of VULNSCOUT_AI_CONTEXT to every variant of the project, and the folders
# of VULNSCOUT_AI_CONTEXT_VARIANT to the variant of the image.
# The host approves each folder with a permit file read by the helper
def vulnscout_ai_context_attach(d):
    import os
    import secrets
    import shutil

    if not vulnscout_ai_context_pairs(d) and not vulnscout_ai_context_pairs(d, "VULNSCOUT_AI_CONTEXT_VARIANT"):
        bb.plain("No AI context folder to attach: VULNSCOUT_AI_CONTEXT and VULNSCOUT_AI_CONTEXT_VARIANT are empty.")
        return
    vulnscout_ai_context_helper_start(d)

    state_dir = d.getVar("VULNSCOUT_AI_CONTEXT_HELPER_DIR")
    try:
        with open(os.path.join(state_dir, "permit.epoch")) as f:
            epoch = f.read().strip()
    except OSError:
        raise RuntimeError("Cannot verify the running host helper, restart it with vulnscout_ai_context_helper_stop.")

    for variant_id, variant in vulnscout_project_variants(d):
        pairs = vulnscout_ai_context_variant_pairs(d, variant)
        if not pairs:
            continue
        # The helper only accepts permit.<12 alphanumeric characters>
        permit = os.path.join(state_dir, "permit." + secrets.token_hex(6))
        os.mkdir(permit, 0o700)
        try:
            for alias, path in pairs:
                with open(os.path.join(permit, alias), "w") as f:
                    f.write(f"{epoch}\0{variant_id}\0{path}")
            args = ['--project', d.getVar("VULNSCOUT_PROJECT"), '--variant', variant,
                    '--ai-context-attach', '--host-permit', os.path.basename(permit)]
            args += [f"{alias}={path}" for alias, path in pairs]
            exit_code = run_vulnscout(d, args)
            if exit_code != 0:
                raise RuntimeError(f"ai-context attach failed for the variant {variant} with exit code {exit_code}.")
        finally:
            shutil.rmtree(permit, ignore_errors=True)

# Attach the default AI context before a task using the AI agent.
def vulnscout_ai_context_auto(d):
    if d.getVar("VULNSCOUT_OFFLINE") == "1":
        return
    if not ((d.getVar("VULNSCOUT_AI_CONTEXT") or "") + (d.getVar("VULNSCOUT_AI_CONTEXT_VARIANT") or "")).strip():
        return
    if not vulnscout_ai_context_supported(d):
        bb.note("The VulnScout image has no ai-context support (v0.26 or later), skipping the AI context.")
        return
    try:
        vulnscout_ai_context_attach(d)
    except Exception as error:
        bb.warn(f"Could not attach the AI context folders: {error}")

# Refuse the tasks using the AI agent in offline mode
def vulnscout_require_online(d, name):
    if d.getVar("VULNSCOUT_OFFLINE") == "1":
        bb.fatal(f"vulnscout {name} needs the network and the AI agent, but VULNSCOUT_OFFLINE is set to 1.")

# Project and variant of the current image
def vulnscout_scope_args(d):
    return ['--project', d.getVar("VULNSCOUT_PROJECT"), '--variant', d.getVar("VULNSCOUT_VARIANT")]

# Option shared by assess and review
def vulnscout_ai_options(d):
    args = []
    model = d.getVar("VULNSCOUT_AI_MODEL")
    timeout = d.getVar("VULNSCOUT_AI_TIMEOUT")
    if model:
        args += ['--model', model]
    if timeout:
        if not timeout.isdigit() or int(timeout) < 1:
            bb.fatal("VULNSCOUT_AI_TIMEOUT must be a positive number of seconds.")
        args += ['--timeout', timeout]
    if d.getVar("VULNSCOUT_AI_DRY_RUN") == "1":
        args += ['--dry-run']
    return args

python do_vulnscout_add() {
    spdx_in_container, cve_check_in_container = copy_sbom_files_to_container(d)
    args = vulnscout_scope_args(d) + ['--add-spdx', spdx_in_container]
    if cve_check_in_container:
        args += ['--add-cve-check', cve_check_in_container]
    run_vulnscout_or_fail(d, "add", args)
}
do_vulnscout_add[nostamp] = "1"
do_vulnscout_add[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' else ''}"
do_vulnscout_add[postfuncs] += "do_stop_vulnscout"
do_vulnscout_add[doc] = "Add the SBOM and the CVE-Check of the image to VulnScout, then process them"
addtask vulnscout_add after do_setup_vulnscout

python do_vulnscout_scan() {
    vulnscout_setup(d)
    scanners = (d.getVar("VULNSCOUT_SCANNERS") or "all").replace(",", " ").split()
    valid = ["grype", "nvd", "osv", "sbom-cve-check", "all"]
    for scanner in scanners:
        if scanner not in valid:
            bb.fatal(f"Invalid scanner: {scanner}. Supported scanners are: {', '.join(valid)}.")
    run_vulnscout_or_fail(d, "scan", vulnscout_scope_args(d) + ['--perform-scans', ",".join(scanners)])
}
do_vulnscout_scan[nostamp] = "1"
do_vulnscout_scan[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' else ''}"
do_vulnscout_scan[postfuncs] += "do_stop_vulnscout"
do_vulnscout_scan[doc] = "Run the vulnerability scanners listed in VULNSCOUT_SCANNERS on the stored data"
addtask vulnscout_scan

python do_vulnscout_refresh() {
    vulnscout_setup(d)
    run_vulnscout_or_fail(d, "refresh", vulnscout_scope_args(d) + ['--refresh-vulnerability-data'])
}
do_vulnscout_refresh[nostamp] = "1"
do_vulnscout_refresh[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' else ''}"
do_vulnscout_refresh[postfuncs] += "do_stop_vulnscout"
do_vulnscout_refresh[doc] = "Refresh the stored vulnerability data of the image, including EPSS"
addtask vulnscout_refresh

python do_vulnscout_assess() {
    vulnscout_require_online(d, "assess")
    vulnscout_setup(d)
    vulnscout_ai_context_auto(d)
    cves = (d.getVar("VULNSCOUT_CVES") or "").split()
    condition = d.getVar("VULNSCOUT_FILTER")
    if bool(cves) == bool(condition):
        bb.fatal("vulnscout assess needs exactly one of VULNSCOUT_CVES or VULNSCOUT_FILTER.")

    args = ['--project', d.getVar("VULNSCOUT_PROJECT"), '--ai-assess', '--variant', d.getVar("VULNSCOUT_VARIANT")]
    for cve in cves:
        args += ['--cve', cve]
    if condition:
        args += ['--filter', condition]
    run_vulnscout_or_fail(d, "assess", args + vulnscout_ai_options(d))
}
do_vulnscout_assess[nostamp] = "1"
do_vulnscout_assess[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' or d.getVar('VULNSCOUT_OFFLINE') != '1' else ''}"
do_vulnscout_assess[postfuncs] += "do_stop_vulnscout"
do_vulnscout_assess[doc] = "Assess vulnerabilities with the AI agent. Set VULNSCOUT_CVES or VULNSCOUT_FILTER"
addtask vulnscout_assess

python do_vulnscout_review() {
    vulnscout_require_online(d, "review")
    vulnscout_setup(d)
    vulnscout_ai_context_auto(d)
    cves = (d.getVar("VULNSCOUT_CVES") or "").split()
    assessment_ids = (d.getVar("VULNSCOUT_REVIEW_ASSESSMENT_IDS") or "").split()
    if bool(cves) == bool(assessment_ids):
        bb.fatal("vulnscout review needs exactly one of VULNSCOUT_CVES or VULNSCOUT_REVIEW_ASSESSMENT_IDS.")

    args = ['--project', d.getVar("VULNSCOUT_PROJECT"), '--ai-review']
    if cves:
        args += ['--variant', d.getVar("VULNSCOUT_VARIANT")]
    for cve in cves:
        args += ['--cve', cve]
    for assessment_id in assessment_ids:
        args += ['--assessment-id', assessment_id]
    if d.getVar("VULNSCOUT_REVIEW_RE_REVIEW") == "1":
        args += ['--re-review']
    run_vulnscout_or_fail(d, "review", args + vulnscout_ai_options(d))
}
do_vulnscout_review[nostamp] = "1"
do_vulnscout_review[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' or d.getVar('VULNSCOUT_OFFLINE') != '1' else ''}"
do_vulnscout_review[postfuncs] += "do_stop_vulnscout"
do_vulnscout_review[doc] = "Review custom assessments with the AI agent. Set VULNSCOUT_CVES or VULNSCOUT_REVIEW_ASSESSMENT_IDS"
addtask vulnscout_review

python do_vulnscout_match_condition() {
    vulnscout_setup(d)
    condition = d.getVar("VULNSCOUT_MATCH_CONDITION")
    if not condition:
        bb.fatal("vulnscout match-condition needs a match condition. Please set VULNSCOUT_MATCH_CONDITION.")

    output_vulnscout = d.getVar("VULNSCOUT_DEPLOY_DIR")
    exit_code = run_vulnscout(d, vulnscout_scope_args(d) + ['--match-condition', condition])

    if exit_code == 2:
        bb.fatal(
            f"\n----------------Vulnscout trigger match_condition----------------\n"
            f"----------Trigger condition set : {condition}---------- \n"
            f"\n---Vulnscout exit with code 2 due to match condition triggered: {condition}---\n"
            f"---Vulnscout has generated multiple files here : {output_vulnscout} ---\n" )
    elif exit_code != 0:
        bb.fatal(f"vulnscout match-condition failed with exit code {exit_code}.")
    bb.plain(
        f"\n---Vulnscout scan completed without triggering match condition: {condition}---\n"
        f"\n---Vulnscout has generated multiple files here : {output_vulnscout} ---\n" )
}
do_vulnscout_match_condition[nostamp] = "1"
do_vulnscout_match_condition[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' else ''}"
do_vulnscout_match_condition[postfuncs] += "do_stop_vulnscout"
do_vulnscout_match_condition[doc] = "Test the stored vulnerabilities against VULNSCOUT_MATCH_CONDITION. Fails if any vulnerability matches"
addtask vulnscout_match_condition

python do_vulnscout_report() {
    vulnscout_setup(d)
    reports = (d.getVar("VULNSCOUT_REPORT") or "").split()
    template_folder = d.getVar("VULNSCOUT_CUSTOM_TEMPLATES_DIR")
    args = vulnscout_scope_args(d) + copy_reports_to_container(d, reports, template_folder)
    exit_code = run_vulnscout(d, args, template_env(d, reports, template_folder))
    if exit_code != 0:
        bb.fatal(f"vulnscout report failed with exit code {exit_code}.")
    print_generated_files(reports, d.getVar("VULNSCOUT_DEPLOY_DIR"))
}
do_vulnscout_report[nostamp] = "1"
do_vulnscout_report[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' else ''}"
do_vulnscout_report[postfuncs] += "do_stop_vulnscout"
do_vulnscout_report[doc] = "Generate Vulnscout report files from custom templates"
addtask vulnscout_report

python do_vulnscout_export() {
    vulnscout_setup(d)
    # Retrieve the export formats and deploy directory
    exports = (d.getVar("VULNSCOUT_EXPORT") or "").split()
    deploy_dir = d.getVar("VULNSCOUT_DEPLOY_DIR")

    # Check if the export formats are valid
    for export in exports:
        if export not in ["spdx", "cdx", "openvex"]:
            bb.fatal(f"Invalid export format: {export}. Supported formats are: spdx, cdx, openvex.")

    # Launch the creation of all the export files
    cmd_export = vulnscout_scope_args(d)
    for export in exports:
        cmd_export += ['--export-' + export]
    run_vulnscout_or_fail(d, "export", cmd_export)

    print_generated_files(exports, deploy_dir)
}
do_vulnscout_export[nostamp] = "1"
do_vulnscout_export[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' else ''}"
do_vulnscout_export[postfuncs] += "do_stop_vulnscout"
do_vulnscout_export[doc] = "Generate export files from VulnScout in a Docker container"
addtask vulnscout_export

python do_vulnscout_export_custom() {
    vulnscout_setup(d)
    kinds = {
        "custom-data": ("--export-custom-vulnscout-data", "custom_vulnscout_data"),
        "custom-openvex": ("--export-custom-openvex-assessments", "custom_openvex"),
        "context": ("--export-context", "context-export"),
    }
    selected = (d.getVar("VULNSCOUT_EXPORT_CUSTOM") or "").split()
    for kind in selected:
        if kind not in kinds:
            bb.fatal(f"Invalid custom export: {kind}. Supported values are: custom-data, custom-openvex, context.")

    # Export each kind on its own: one without data must not prevent the others
    exported = []
    for kind in selected:
        if run_vulnscout(d, vulnscout_scope_args(d) + [kinds[kind][0]]) == 0:
            exported.append(kinds[kind][1])
        else:
            bb.warn(f"Nothing exported for {kind}, see the messages above.")
    if selected and not exported:
        bb.fatal("vulnscout export failed: no custom analysis could be exported.")
    print_generated_files(exported, d.getVar("VULNSCOUT_DEPLOY_DIR"))
}
do_vulnscout_export_custom[nostamp] = "1"
do_vulnscout_export_custom[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' else ''}"
do_vulnscout_export_custom[postfuncs] += "do_stop_vulnscout"
do_vulnscout_export_custom[doc] = "Export the custom analysis (assessments, AI context) selected in VULNSCOUT_EXPORT_CUSTOM"
addtask vulnscout_export_custom

python do_vulnscout_import_context() {
    import os
    import subprocess
    context_file = d.getVar("VULNSCOUT_IMPORT_CONTEXT_FILE")
    if not context_file or not os.path.isfile(context_file):
        bb.fatal("vulnscout import context needs an existing file. Please set VULNSCOUT_IMPORT_CONTEXT_FILE.")
    vulnscout_setup(d)
    in_container = "/tmp/" + os.path.basename(context_file)
    subprocess.run([container_engine(d), 'cp', context_file, 'vulnscout:' + in_container], check=True)
    # Import into this image's project and variant, whatever the names in the file
    run_vulnscout_or_fail(d, "import context", vulnscout_scope_args(d) + ['--retarget-context', '--import-context', in_container])
}
do_vulnscout_import_context[nostamp] = "1"
do_vulnscout_import_context[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' else ''}"
do_vulnscout_import_context[postfuncs] += "do_stop_vulnscout"
do_vulnscout_import_context[doc] = "Import the AI context (context, system, threat model, risks) of the file VULNSCOUT_IMPORT_CONTEXT_FILE"
addtask vulnscout_import_context

python do_vulnscout_serve() {
    vulnscout_setup(d)
    vulnscout_ai_context_auto(d)

    engine = container_engine(d)
    port = int(d.getVar("VULNSCOUT_ENV_FLASK_RUN_PORT"))

    # Warn if Flask is already serving inside the container
    check_vulnscout_port(d, port)

    cmd = f"{engine} exec vulnscout /scan/src/entrypoint.sh --serve ; echo; echo Container exited. Press any key to close...; read x"
    oe_terminal(cmd, "Vulnscout Container Logs", d)
}
do_vulnscout_serve[nostamp] = "1"
do_vulnscout_serve[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' or d.getVar('VULNSCOUT_OFFLINE') != '1' else ''}"
do_vulnscout_serve[postfuncs] += "do_stop_vulnscout"
do_vulnscout_serve[doc] = "Open a new terminal and launch the VulnScout web interface on the stored data"
addtask vulnscout_serve

python do_vulnscout_ai_context_attach() {
    vulnscout_require_online(d, "ai-context attach")
    vulnscout_setup(d)
    if not vulnscout_ai_context_supported(d):
        bb.fatal("The VulnScout image has no ai-context support, use VulnScout v0.26 or later.")
    try:
        vulnscout_ai_context_attach(d)
    except RuntimeError as error:
        bb.fatal(str(error))
}
do_vulnscout_ai_context_attach[nostamp] = "1"
do_vulnscout_ai_context_attach[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' or d.getVar('VULNSCOUT_OFFLINE') != '1' else ''}"
do_vulnscout_ai_context_attach[postfuncs] += "do_stop_vulnscout"
do_vulnscout_ai_context_attach[doc] = "Attach the host folders of VULNSCOUT_AI_CONTEXT (default: the build directory and the layers) to the AI context, read-only"
addtask vulnscout_ai_context_attach

python do_vulnscout_ai_context_list() {
    vulnscout_setup(d)
    vulnscout_ai_context_run_on_variants(d, "ai-context list", lambda variant: ['--ai-context-list'])
}
do_vulnscout_ai_context_list[nostamp] = "1"
do_vulnscout_ai_context_list[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' else ''}"
do_vulnscout_ai_context_list[postfuncs] += "do_stop_vulnscout"
do_vulnscout_ai_context_list[doc] = "List the host folders attached to the AI context and their availability"
addtask vulnscout_ai_context_list

python do_vulnscout_ai_context_detach() {
    vulnscout_setup(d)
    def aliases(variant):
        names = [entry.partition("=")[0] for entry in (d.getVar("VULNSCOUT_AI_CONTEXT") or "").split()]
        if variant == d.getVar("VULNSCOUT_VARIANT"):
            names += [entry.partition("=")[0] for entry in (d.getVar("VULNSCOUT_AI_CONTEXT_VARIANT") or "").split()]
        return names
    if not aliases(d.getVar("VULNSCOUT_VARIANT")):
        bb.fatal("vulnscout ai-context detach needs the aliases to detach. Please set VULNSCOUT_AI_CONTEXT or VULNSCOUT_AI_CONTEXT_VARIANT.")
    vulnscout_ai_context_run_on_variants(d, "ai-context detach", lambda variant: ['--ai-context-detach'] + aliases(variant) if aliases(variant) else [])
}
do_vulnscout_ai_context_detach[nostamp] = "1"
do_vulnscout_ai_context_detach[network] = "${@'1' if d.getVar('VULNSCOUT_CONTAINER_ENGINE') == 'podman' else ''}"
do_vulnscout_ai_context_detach[postfuncs] += "do_stop_vulnscout"
do_vulnscout_ai_context_detach[doc] = "Detach the folders of VULNSCOUT_AI_CONTEXT from the AI context"
addtask vulnscout_ai_context_detach

python do_vulnscout_ai_context_helper_stop() {
    vulnscout_ai_context_helper_stop(d)
}
do_vulnscout_ai_context_helper_stop[nostamp] = "1"
do_vulnscout_ai_context_helper_stop[doc] = "Stop the host helper serving the AI context folders"
addtask vulnscout_ai_context_helper_stop

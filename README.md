# meta-vulnscout

![VulnScout logo](img/vulnscout-logo.jpeg)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

`meta-vulnscout` is a Yocto meta-layer that uses
[VulnScout](https://vulnscout.io) to scan a project, export its Software Bill of
Materials (SBOM), and list the vulnerabilities affecting it.

Currently the supported formats are: CycloneDX, SPDX and OpenVEX.

<!-- doc-section:pipeline -->

## VulnScout Pipeline

![VulnScout full pipeline: Import, Enrich, Assess, Enforce, and Share, with optional AI assistance during assessment.](img/vulnscout-pipeline.svg)

VulnScout manages the vulnerabilities of a project in five stages that can be
repeated whenever the inputs, the advisories or the product context change.
Each stage matches BitBake tasks of this layer:

| Stage | Goal | BitBake tasks |
| ----- | ---- | ------------- |
| 01 - Import | Add the image SBOM and its sbom-cve-check findings | `vulnscout_add` |
| 02 - Enrich | Run scanners and refresh the vulnerability metadata (EPSS, advisories) | `vulnscout_scan`, `vulnscout_refresh` |
| 03 - Assess | Set the status and rationale of each vulnerability, in the web interface or with optional AI assistance (human-reviewed) | `vulnscout_serve`, `vulnscout_assess`, `vulnscout_review`, `vulnscout_ai_context_attach`, `vulnscout_import_context` |
| 04 - Enforce | Fail the build when vulnerabilities match a condition | `vulnscout_match_condition` |
| 05 - Share | Generate reports, export SBOMs, VEX and the custom analysis | `vulnscout_report`, `vulnscout_export`, `vulnscout_export_custom` |

See [01 - Import](#01---import), [02 - Enrich](#02---enrich), [03 - Assess](#03---assess),
[04 - Enforce](#04---enforce) and [05 - Share](#05---share) for the details of each stage.

### Commands

Each `vulnscout` CLI command has a matching BitBake task named
`vulnscout_<command>` (hyphens become underscores):

| VulnScout CLI | BitBake task | Purpose |
| ------------- | ------------ | ------- |
| `vulnscout add` | `-c vulnscout_add` | Add the image SBOM (with the sbom-cve-check findings), then process them |
| `vulnscout scan` | `-c vulnscout_scan` | Run the vulnerability scanners (`VULNSCOUT_SCANNERS`) |
| `vulnscout refresh` | `-c vulnscout_refresh` | Refresh the stored vulnerability data, including EPSS |
| `vulnscout serve` | `-c vulnscout_serve` | Start the web interface |
| `vulnscout assess` | `-c vulnscout_assess` | Assess vulnerabilities with the AI agent |
| `vulnscout review` | `-c vulnscout_review` | Review custom assessments with the AI agent |
| `vulnscout ai-context attach` | `-c vulnscout_ai_context_attach` | Attach host folders to the AI context of every variant of the project, read-only |
| `vulnscout ai-context list` | `-c vulnscout_ai_context_list` | List the attached folders and their availability |
| `vulnscout ai-context detach` | `-c vulnscout_ai_context_detach` | Detach the folders of `VULNSCOUT_AI_CONTEXT` |
| `vulnscout ai-context helper stop` | `-c vulnscout_ai_context_helper_stop` | Stop the host helper serving the folders |
| `vulnscout match-condition` | `-c vulnscout_match_condition` | Fail if a stored vulnerability matches `VULNSCOUT_MATCH_CONDITION` |
| `vulnscout report` | `-c vulnscout_report` | Generate reports |
| `vulnscout export` | `-c vulnscout_export` | Export SBOMs |
| `vulnscout export custom-data custom-openvex context` | `-c vulnscout_export_custom` | Export the custom analysis (`VULNSCOUT_EXPORT_CUSTOM`) |
| `vulnscout import context` | `-c vulnscout_import_context` | Import the AI context of `VULNSCOUT_IMPORT_CONTEXT_FILE` |

Only `vulnscout_add` reads the SBOM file of the image, so it
depends on the image build. The other tasks use the data already stored by
`vulnscout_add` and do not rebuild the image.

<!-- doc-section:getting-started -->

## Getting Started

### Requirements

- `docker` or `podman` command (select with `VULNSCOUT_CONTAINER_ENGINE = "podman"`, default `docker`)

- `python3-packaging` package

### Installation

Clone the repository next to where you store your other layers (like `sources`
or `layers` directory) and add it to your `build/conf/bblayers.conf` file:

```sh
git clone https://github.com/savoirfairelinux/meta-vulnscout.git
```

And in your `bblayers.conf` file add the line:

```sh
BBLAYERS += "/path/to/meta-vulnscout"
```

### Configure Distro

The `defaultsetup-vulnscout` distro provided in this repository enables all
meta-vulnscout features. Alternatively, keep your existing distro and use one
of the manual configuration methods below. Do not select
`defaultsetup-vulnscout` and manually include the configuration fragments at
the same time.

To enable and configure VulnScout for all images, add the following lines to
your `local.conf` or distro config:

```sh
# Enable sbom-cve-check with its recommended settings
require conf/distro/include/sbom-cve-check.inc

# Enable VulnScout and SPDX generation
require conf/distro/include/vulnscout-core.inc
```

This configuration enables VulnScout and Yocto's **sbom-cve-check** class for
all image recipes and should be sufficient for most users.

For more fine-grained control on which images have VulnScout enabled, do not use
the `vulnscout-core.inc` fragment. Add the following to your `local.conf` or
distro config instead:

```sh
# Enable sbom-cve-check with its recommended settings
require conf/distro/include/sbom-cve-check.inc

# Inherit create-spdx to generate SBOMs
# May be required if not using poky distro
INHERIT += "create-spdx"

HOSTTOOLS_NONFATAL += "docker podman"
```

And then manually add `inherit vulnscout` in specific image recipes to enable
VulnScout for them.

The `vulnscout` BitBake configuration fragment is another way to enable
VulnScout (it adds the `vulnscout` class to `IMAGE_CLASSES` and the container
engines to `HOSTTOOLS_NONFATAL`). The SPDX generation and sbom-cve-check
settings above are still needed:

```sh
bitbake-config-build enable-fragment meta-vulnscout/vulnscout
```

The `sbom-cve-check.inc` fragment enables the **sbom-cve-check** image class and
provides its recommended source and SPDX settings directly. No `OE_FRAGMENTS`
entry or generated `toolcfg.conf` is required.

<!-- doc-section:import -->

## 01 - Import

### Projects and Variants

meta-vulnscout organises data into *projects* and *variants*.\
 A project typically maps to a product, and variants represent different builds or architectures as the machine, the image or even the distro (e.g. `x86_64`, `aarch64`).

 By default the project name is default and can be changed through the variable `VULNSCOUT_PROJECT` in the *local.conf* file.

And the variant is set as `<distro>_<machine>_<image>` of your build (e.g. poky_qemux86-64_core-image-minimal).
It can be changed through the variable `VULNSCOUT_VARIANT` in the *local.conf* file.

### Import the Image

The image SBOM, which includes the sbom-cve-check findings, is added to VulnScout with:

```sh
bitbake core-image-minimal -c vulnscout_add
```

A normal build does not touch VulnScout. The first VulnScout task you run
creates a `.vulnscout` folder in `${TOPDIR}/..` (can be modified with variable
`VULNSCOUT_ROOT_DIR`) and the container, so a missing container engine is
reported at that point and only for the image you target.

<!-- doc-section:enrich -->

## 02 - Enrich

### Scan

Importing an image only records the vulnerabilities reported by
sbom-cve-check in its SBOM. Scanning matches the packages of the image against vulnerability
databases to discover additional findings that the import did not report. It
does not prove that a finding is exploitable in your product: that is decided in
[03 - Assess](#03---assess).

`vulnscout_scan` runs the scanners selected by `VULNSCOUT_SCANNERS` (`grype`,
`nvd`, `osv`, `sbom-cve-check`, or `all`, the default) on the stored data.
Several scanners can be listed, separated by spaces or commas:

```sh
VULNSCOUT_SCANNERS = "nvd osv"
```

To choose the scanners for a single run, without editing `local.conf`, pass
the variable through `BB_ENV_PASSTHROUGH_ADDITIONS`:

```sh
BB_ENV_PASSTHROUGH_ADDITIONS+=" VULNSCOUT_SCANNERS" \
VULNSCOUT_SCANNERS="nvd osv" \
bitbake core-image-minimal -c vulnscout_scan
```

```sh
bitbake core-image-minimal -c vulnscout_scan
```

### Refresh

Vulnerability intelligence changes over time: new advisories are published and
exploit probabilities move. Refreshing updates the data of the vulnerabilities
already stored (NVD, EPSS, ENISA EUVD and GitHub Advisory) so that the
assessment relies on current information. It does not discover new
vulnerabilities, so run `vulnscout_scan` first when new ones are expected, and
repeat the refresh periodically, even for an unchanged image.

`vulnscout_refresh` runs it on the stored data:

```sh
bitbake core-image-minimal -c vulnscout_refresh
```

<!-- doc-section:assess -->

## 03 - Assess

### Serve Web Interface

```sh
bitbake core-image-minimal -c vulnscout_serve
```

`vulnscout_serve` starts the web interface on the stored data, so it can be run
again later without adding or scanning again.

Or you can do it manually with the command (use `podman` instead of `docker`
with `VULNSCOUT_CONTAINER_ENGINE = "podman"`):

```shell
docker exec vulnscout /scan/src/entrypoint.sh --serve
```

Without a custom configuration, a web interface will be started at the address
`http://localhost:7275`

### Assess and Review With AI

`vulnscout_assess` and `vulnscout_review` use the AI provider configured for
VulnScout (`AI_PROVIDER`, `AI_AUTH_CREDENTIALS`, and optionally `AI_MODEL` and
`AI_BASE_URL`). Set them in `VULNSCOUT_CONFIG_FILE`, which is read by the
container. The setup task keeps these entries.

`vulnscout_assess` needs exactly one of `VULNSCOUT_CVES` (vulnerability
IDs separated by spaces) or `VULNSCOUT_FILTER` (a match-condition
expression). Each result is a pending AI assessment:

```sh
VULNSCOUT_FILTER = "pending and cvss >= 9"
```

`vulnscout_review` reviews custom (user) assessments, and needs exactly one of
`VULNSCOUT_CVES` or `VULNSCOUT_REVIEW_ASSESSMENT_IDS`. Set
`VULNSCOUT_REVIEW_RE_REVIEW = "1"` to review targets whose review is still
fresh.

Both tasks accept `VULNSCOUT_AI_MODEL`, `VULNSCOUT_AI_TIMEOUT` (seconds per
agent turn) and `VULNSCOUT_AI_DRY_RUN = "1"` to list the targets without calling
the AI. Use `BB_ENV_PASSTHROUGH_ADDITIONS` to set them from the command line:

```sh
BB_ENV_PASSTHROUGH_ADDITIONS+=" VULNSCOUT_FILTER VULNSCOUT_AI_DRY_RUN" \
VULNSCOUT_FILTER="pending and cvss >= 9" VULNSCOUT_AI_DRY_RUN=1 \
bitbake core-image-minimal -c vulnscout_assess
```

### Attach Host Folders to the AI Context

The AI agent can browse, read and search host folders, read-only and without
copying them. By default the build directory (`build`) and the layers
(`layers`, the common parent of the layers in `BBLAYERS`) are attached to the
image, before `vulnscout_serve`, `vulnscout_assess` and `vulnscout_review`.
The agent refers to them with the file IDs `mount:build` and `mount:layers`.

`VULNSCOUT_AI_CONTEXT` lists the `alias=path` pairs. Aliases are 1 to 32
lowercase letters, digits, `_` or `-`. Add other folders, or set an empty value
to attach nothing:

```sh
VULNSCOUT_AI_CONTEXT:append = " docs=/path/to/docs"
```

These folders are attached to every variant of `VULNSCOUT_PROJECT`, since the
CVEs analysed by the AI agent are shared by the variants. To attach a folder to
the variant of one image only, set `VULNSCOUT_AI_CONTEXT_VARIANT` for that image
with a `pn-` override. For example, with two images each having its own
documentation:

```sh
VULNSCOUT_AI_CONTEXT_VARIANT:pn-core-image-minimal = "docs=/path/to/minimal-docs"
VULNSCOUT_AI_CONTEXT_VARIANT:pn-core-image-sato = "docs=/path/to/sato-docs"
```

Both variants see `build` and `layers`, and each one sees its own `docs`. The
aliases of `VULNSCOUT_AI_CONTEXT_VARIANT` must differ from the ones of
`VULNSCOUT_AI_CONTEXT`. Like the shared folders, they are attached when the
image is served, and detached by `vulnscout_ai_context_detach`.

The attached folders are served by a helper that runs on the host as your user,
and only the folders listed in `VULNSCOUT_AI_CONTEXT` are approved. Hidden and
sensitive folders cannot be attached. The helper keeps running after the tasks
and is stopped with `-c vulnscout_ai_context_helper_stop`. The tasks
`vulnscout_ai_context_attach`, `vulnscout_ai_context_list` and
`vulnscout_ai_context_detach` manage the folders explicitly; the image must
have been added with `vulnscout_add` first. The folders are attached to every
variant of `VULNSCOUT_PROJECT` known to VulnScout, not only to the one of the
current image, since the CVEs analysed by the AI agent are shared by the
variants. A variant added later gets them on the next attach or serve.

To work offline, set `VULNSCOUT_OFFLINE = "1"`. No folder is attached or served
by the host helper, and `vulnscout_assess`, `vulnscout_review` and
`vulnscout_ai_context_attach` stop with an error. The other tasks, including
`vulnscout_serve`, are unchanged. The AI tasks run without BitBake network
isolation, which the host helper needs to recognise the container.

This needs a VulnScout image with the `ai-context` command (v0.26 or later);
with an older image the folders are skipped.

### Import AI Context

The AI context describes the product to the AI agent: the project and variant
context, the system description, the threat model and the risks. It is used
when the agent assesses and reviews vulnerabilities, so the better it is, the
more relevant the proposed assessments are. Import a context exported from
another VulnScout instance, or from another build, with
`VULNSCOUT_IMPORT_CONTEXT_FILE`:

```sh
BB_ENV_PASSTHROUGH_ADDITIONS+=" VULNSCOUT_IMPORT_CONTEXT_FILE" \
VULNSCOUT_IMPORT_CONTEXT_FILE="/path/to/context-export.json" \
bitbake core-image-minimal -c vulnscout_import_context
```

The context is imported into the project and variant of the image, whatever
the names stored in the file, and **overwrites** the context already saved for
them. The image must have been added with `vulnscout_add` first.

> **WARNING**\
> _The AI agent trusts the context as written: the threat model and the risks
> guide its assessments. Only import a file you have reviewed, as a wrong or
> malicious context leads to wrong "not affected" conclusions. Pending AI
> assessments depend on the context they were made with, so assess again
> after changing it._

The context can also be filled from a document (for example a Threagile
model) with **Fill from document with AI** in the AI tab of the web
interface; export it afterwards with `vulnscout_export_custom` to reuse it.

<!-- doc-section:enforce -->

## 04 - Enforce

`vulnscout_match_condition` makes the build fail when a stored vulnerability
matches a condition. It works on the data stored by `vulnscout_add`, so run the
import and enrich stages first. It exits with an error when the condition
matches, so run it last when chaining the tasks:

```sh
bitbake core-image-minimal -c vulnscout_add
bitbake core-image-minimal -c vulnscout_scan
bitbake core-image-minimal -c vulnscout_report
bitbake core-image-minimal -c vulnscout_match_condition
```

All the files generated by `vulnscout` will be placed by default here:
`<project_root>/.vulnscout/`

### Match Condition

`vulnscout_match_condition` uses the _match condition_ set in the
`VULNSCOUT_MATCH_CONDITION` variable. It can be given from the command line with an environment variable.

First you need to export the environment variable
`BB_ENV_PASSTHROUGH_ADDITIONS+=" VULNSCOUT_MATCH_CONDITION"`\
For example, using the `export` command:

```bash
export BB_ENV_PASSTHROUGH_ADDITIONS+=" VULNSCOUT_MATCH_CONDITION"
```

Or every time you launch the task:

```bash
BB_ENV_PASSTHROUGH_ADDITIONS+=" VULNSCOUT_MATCH_CONDITION" bitbake core-image-minimal -c vulnscout_match_condition
```
Now you can specify the match condition with the `VULNSCOUT_MATCH_CONDITION`
variable every time you use the task:

```bash
VULNSCOUT_MATCH_CONDITION="cvss >= 9.0 and (pending == true or affected == true)" BB_ENV_PASSTHROUGH_ADDITIONS+=" VULNSCOUT_MATCH_CONDITION" bitbake core-image-minimal -c vulnscout_match_condition
```

With this command, `vulnscout` will list all the CVEs of the vulnerabilities
with a CVSS score equal to or higher than 9.0.

It's possible to set more than one condition:
```bash
VULNSCOUT_MATCH_CONDITION="cvss >= 9.0 or (cvss >= 7.0 and epss >= 50%)" bitbake core-image-minimal -c vulnscout_match_condition
```

With this command, `vulnscout` will list all vulnerabilities critical (CVSS >=
9.0) or those with both a high CVSS and EPSS score.

> **NOTE**\
> _Setting up the match condition this way will override the
> "VULNSCOUT_MATCH_CONDITION"_

> **WARNING**\
> _If you set the "VULNSCOUT_MATCH_CONDITION" with the `export` command in your
> shell, it will always use it until you set it to null_

<!-- doc-section:share -->

## 05 - Share

### Generating Reports

meta-vulnscout is capable of generating built-in reports and even custom ones.
The built-in reports are the following:
  - all_assessments.adoc
  - match_condition.adoc
  - summary.adoc
  - time_estimate.csv
  - vulnerabilities.csv
  - vulnerability_summary.txt

All Custom reports must be placed in the following folder _.vulnscout/custom\_templates_
Custome report should follow the [template format of VulnScout](https://github.com/savoirfairelinux/vulnscout/blob/main/doc/source/templates.md).

> **NOTE**\
> _The custom_templates could be changed through the
> "VULNSCOUT_CUSTOM_TEMPLATES_DIR" variable in the *local.conf* file._

Multiple reports can be created within one command from the stored data.

You must specify the reports you wish to generate to the variable "VULNSCOUT_REPORT" in the *local.conf* file.
By default it will generate the summary.adoc

Example:
``` bash
VULNSCOUT_REPORT = "summary.adoc time_estimate.csv"
```

Then reports can be created using the command:

``` bash
bitbake core-image-minimal -c vulnscout_report
```

The reports are generated by default in the folder `.vulnscout/<image_basename-machine_suffix>/`

#### Use Environment Variables in Templates

VulnScout templates can read host environment variables with
`env(name, default="")`. `vulnscout_report` detects the literal `env("...")`
references of the templates in the `custom_templates` directory and gives
their values to VulnScout. Dynamic names and references found only in
included templates are not detected.

Example, a `.vulnscout/custom_templates/release.adoc` template:

```
= Report for {{ env("PRODUCT_NAME", "unknown product") }}

Release: {{ env("RELEASE_VERSION", "unreleased") }}
```

Pass the variables through BitBake, then generate the report:

```sh
BB_ENV_PASSTHROUGH_ADDITIONS+=" PRODUCT_NAME RELEASE_VERSION VULNSCOUT_REPORT" \
PRODUCT_NAME="My Product" RELEASE_VERSION="1.2.0" \
VULNSCOUT_REPORT="release.adoc" \
bitbake core-image-minimal -c vulnscout_report
```

A variable that is not set uses the default given in the template.

### Exporting SBOM Files

meta-vulnscout can export the enriched project data as standard SBOM formats.
Exported files are written to the outputs directory (default: `.vulnscout/<image_basename-machine_suffix>/`).

To export the SBOM files, set the formats to export in `VULNSCOUT_EXPORT` in
the *local.conf*.

For now you can export three types of SBOM:
  - cdx
  - spdx
  - openvex

Example:

``` bash
VULNSCOUT_EXPORT = "cdx openvex"
```

Then launch the command:

``` bash
bitbake core-image-minimal -c vulnscout_export
```

To export only CycloneDX (cdx) for a single run, without editing `local.conf`,
pass the variable through `BB_ENV_PASSTHROUGH_ADDITIONS`:

``` bash
BB_ENV_PASSTHROUGH_ADDITIONS+=" VULNSCOUT_EXPORT" \
VULNSCOUT_EXPORT="cdx" \
bitbake core-image-minimal -c vulnscout_export
```

### Export Custom Analysis

The analysis done in the web interface (custom assessments, pending AI
assessments, CVSS scores and time estimates), and the AI context, can be
exported to keep a backup, share it with another instance or restore it after
a database reset. Select what to export with `VULNSCOUT_EXPORT_CUSTOM`:

  - `custom-data`: the VulnScout JSON file of the assessments, pending AI
    assessments, CVSS scores and time estimates
  - `custom-openvex`: the assessments as OpenVEX files, one per variant
  - `context`: the AI context (context, system, threat model and risks)

A kind without any data (for example no custom assessment yet) is skipped
with a warning. By default all three are exported:

``` bash
bitbake core-image-minimal -c vulnscout_export_custom
```

To export only the AI context for a single run:

``` bash
BB_ENV_PASSTHROUGH_ADDITIONS+=" VULNSCOUT_EXPORT_CUSTOM" \
VULNSCOUT_EXPORT_CUSTOM="context" \
bitbake core-image-minimal -c vulnscout_export_custom
```

The files are written to the outputs directory
(`.vulnscout/<image_basename-machine_suffix>/`), for example
`context-export.json`, which can be imported again with
`vulnscout_import_context`.

<!-- doc-section:docker-web-interface -->

## Using the Web Interface When Building in a Docker Container

The Yocto tasks of meta-vulnscout create and start a Docker container, and
`vulnscout_serve` makes its Web interface available.

Using a Docker container to build the project requires additional configuration
to access the web interface.

Indeed, the web interface won't be mapped to the host if the Docker container
used to build is not properly configured.

CQFD requires adding `docker-cli` to *.cqfd/docker/Dockerfile* and exporting the
following variable:

``` bash
export CQFD_EXTRA_RUN_ARGS="-v /run/docker.sock:/run/docker.sock"
```

For a permanent change, you can instead modify the `.cqfdrc` file with
`docker_run_args="-v /run/docker.sock:/run/docker.sock"`.

Now, you can build your image and use the `vulnscout_serve` task with one of these
commands:

**If you use CQFD and KAS**
``` bash
cqfd kas shell -c "bitbake -c <your_Yocto_image> -c vulnscout_serve"
```

**If you use CQFD and the script build.sh made by Savoir-faire Linux**
```bash
cqfd run ./build.sh -- bitbake <your_Yocto_image> -c vulnscout_serve
```

<!-- doc-section:variables -->

## Variables Glossary

meta-vulnscout can be configured through variables in the *local.conf*.
Here is a recap of all the variable and their impact:

| Variable | Purpose |
| -------- | ------- |
| `VULNSCOUT_ROOT_DIR` | Root directory of the ./vulnscout |
| `VULNSCOUT_BASE_DIR` | Base directory of the ./vulnscout configuration and output files |
| `VULNSCOUT_DEPLOY_DIR` | Directory of the ouput files (reports, exports, ...) |
| `VULNSCOUT_CACHE_DIR` | Directory of the cache used by vulnscout (database, docker config file) |
| `VULNSCOUT_CUSTOM_TEMPLATES_DIR` | Directory used to implement custom template to vulnscout |
| `VULNSCOUT_CONFIG_FILE` | Docker config file |
| `VULNSCOUT_VARIANT` | Name of the variant used in vulnscout |
| `VULNSCOUT_PROJECT` | Name of the project used in vulnscout |
| `VULNSCOUT_EXPORT` | SBOM files to generate with the command `-c vulnscout_export` ( the value has to bee spdx, openvex or cdx) |
| `VULNSCOUT_EXPORT_CUSTOM` | Custom analysis to export with `-c vulnscout_export_custom`: `custom-data`, `custom-openvex` and/or `context`. Default: all three |
| `VULNSCOUT_IMPORT_CONTEXT_FILE` | AI context file imported with `-c vulnscout_import_context` |
| `VULNSCOUT_REPORT` | Reports to generate with the command `-c vulnscout_report` using templates. |
| `VULNSCOUT_SCANNERS` | Scanners run by `-c vulnscout_scan`: `grype`, `nvd`, `osv`, `sbom-cve-check` or `all` (default) |
| `VULNSCOUT_CVES` | Vulnerability IDs assessed by `-c vulnscout_assess` (not with `VULNSCOUT_FILTER`) or whose custom assessments are reviewed by `-c vulnscout_review` (not with `VULNSCOUT_REVIEW_ASSESSMENT_IDS`) |
| `VULNSCOUT_MATCH_CONDITION` | Match-condition expression tested by `-c vulnscout_match_condition`, which fails if a stored vulnerability matches |
| `VULNSCOUT_FILTER` | Match-condition expression selecting the vulnerabilities assessed by `-c vulnscout_assess` (not with `VULNSCOUT_CVES`) |
| `VULNSCOUT_REVIEW_ASSESSMENT_IDS` | Assessment IDs reviewed by `-c vulnscout_review` (not with `VULNSCOUT_CVES`) |
| `VULNSCOUT_REVIEW_RE_REVIEW` | Set to `1` to also review targets whose review is still fresh |
| `VULNSCOUT_AI_MODEL` | Model used by assess and review instead of `AI_MODEL` |
| `VULNSCOUT_AI_TIMEOUT` | Limit in seconds for each agent turn of assess and review (600 by default) |
| `VULNSCOUT_AI_DRY_RUN` | Set to `1` to list the assess and review targets without calling the AI |
| `VULNSCOUT_OFFLINE` | Set to `1` to work offline: nothing is attached to the AI context and the AI tasks are refused. Default `0`. |
| `VULNSCOUT_AI_CONTEXT` | `alias=path` host folders attached read-only to the AI context. Default: the build directory and the layers. Empty to attach nothing |
| `VULNSCOUT_AI_CONTEXT_VARIANT` | `alias=path` host folders attached only to the variant of the image, read-only. Default empty |
| `VULNSCOUT_CHECK_REQUIREMENTS` | Set to `0` to not require the image SBOM file in the setup (done by the tasks using stored data) |
| `VULNSCOUT_IMAGE_VERSION` | Version of the container image to use. If the version set in the variable is not the same as the container image used, recreate the vulnscout container. |
| `VULNSCOUT_IMAGE` | Fully qualified name of the container image to use for vulnscout container (Podman refuses short names without a TTY). |
| `VULNSCOUT_CONTAINER_ENGINE` | Container engine command, `docker` (default) or `podman`. |
| `VULNSCOUT_BIND_ADDRESS` | Host address the VulnScout port is published on. Default `127.0.0.1`, which is required for the AI agent chat; use `0.0.0.0` to expose the interface on the network (agent chat disabled). |
| `VULNSCOUT_ENV_VERBOSE_MODE` | Enable or disable the verbose mode (false by default) |
| `VULNSCOUT_ENV_FLASK_RUN_PORT` | Port vulnscout used for the Web Interface (7275 by default) |
| `VULNSCOUT_ENV_FLASK_RUN_HOST` | IP used on the host for the Web Interface (0.0.0.0 by default) |
| `VULNSCOUT_ENV_IGNORE_PARSING_ERRORS` | Enable or disable to ignore parsing error found in the entry SBOM files. (false by default) |

## Maintainer and Patches

Maintainer: Valentin Boudevin <valentin.boudevin@savoirfairelinux.com>

Submit patches and bug reports through the
[meta-vulnscout GitHub repository](https://github.com/savoirfairelinux/meta-vulnscout).
Each patch should include a clear commit message and a `Signed-off-by` line.

### Layer Validation

Run `yocto-check-layer` through its wrapper from an initialized OE-Core build
environment. The wrapper creates an isolated temporary build and prevents a
KAS configuration that already contains meta-vulnscout from adding the layer a
second time:

```sh
yocto-check-layer-wrapper /path/to/meta-vulnscout \
  --dependency /path/to/openembedded-core/meta
```

<!-- doc-section:license -->

## License

`Copyright (C) 2025-2026 Savoir-faire Linux, Inc.`

meta-vulnscout is released under the Apache License 2.0.

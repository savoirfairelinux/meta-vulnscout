meta-vulnscout
==============

``meta-vulnscout`` is a Yocto meta-layer that uses VulnScout to scan a project,
export its Software Bill of Materials (SBOM), and list the vulnerabilities
affecting it.

What is VulnScout?
------------------

`VulnScout <https://vulnscout.io>`_ is an open-source, SBOM-first platform for
identifying, assessing, and managing vulnerabilities in software components and
dependencies. It imports a Software Bill of Materials (SBOM), discovers and
enriches the vulnerabilities affecting it, records product-specific
assessments (optionally with human-reviewed AI assistance), enforces policy
checks, and shares the results as reports and VEX or SBOM exports.

This layer runs VulnScout in a container and exposes its commands as BitBake
tasks, following the VulnScout pipeline: Import, Enrich, Assess, Enforce and
Share.

For the full description of VulnScout, its features and its documentation, see
the main repository: https://github.com/savoirfairelinux/vulnscout

.. toctree::
   :maxdepth: 2
   :caption: Contents:

   pipeline
   getting-started
   import
   enrich
   assess
   enforce
   share
   cve-check-improvements
   nvd-download
   docker-web-interface
   meta-sbom-cve-check
   variables
   maintainer-and-patches
   license

#!/usr/bin/env bash
# Local run of the same SonarQube check CI does: a throwaway SonarQube in Docker, our overall-code gate.
#   docker run -d --name sonarqube -p 9000:9000 sonarqube@sha256:94ee8e7807f7eabc591eb00000a71d6d4e13327e631a3af0cd9b8abe2d3d6be6
#   scripts/sonar_local.sh
set -euo pipefail
pytest -q -p no:cacheprovider --cov --cov-report=xml:coverage.xml --junitxml=pytest-junit.xml >/dev/null
SONAR_URL=${SONAR_URL:-http://localhost:9000} scripts/sonar_scan.sh results/scans

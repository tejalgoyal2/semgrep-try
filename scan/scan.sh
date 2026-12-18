#!/usr/bin/env bash
# One scanner per call, so each shows as its own pipeline step, but the
# commands live here once and both CI systems run exactly the same thing.
#   scan.sh sast    <target> <out>   Semgrep: custom rules + registry pack
#   scan.sh sca     <target> <out>   Syft CycloneDX SBOM, then Grype on the SBOM
#   scan.sh secrets <target> <out>   gitleaks over the full git history
# Scanners never fail the step on findings; gate.py makes the decision.
set -euo pipefail
STEP=${1:?sast|sca|secrets}
TARGET=$(cd "${2:-.}" && pwd)
mkdir -p "${3:-out}/raw" "${3:-out}/sbom"; OUT=$(cd "${3:-out}" && pwd)
# Layout: raw/ scanner output, never published (gitleaks puts commit author
# emails in it); sbom/ CycloneDX SBOMs; gate.py then writes sarif/ (sanitized)
# and report/ (summary.md, findings.json).
RAW="$OUT/raw"
HERE=$(cd "$(dirname "$0")" && pwd)
RULES="${CUSTOM_RULES:-$HERE/../rules}"
REGISTRY="${SEMGREP_REGISTRY_CONFIG:-p/default}"

case "$STEP" in
  sast)
    # Paths in SARIF come out relative to the target, which the gate relies on.
    cd "$TARGET"
    semgrep scan --metrics=off --quiet --disable-version-check \
      --config "$RULES" ${REGISTRY:+--config "$REGISTRY"} \
      --sarif --output "$RAW/semgrep.sarif" .
    ;;
  sca)
    # Scan the SBOM, not the source: the gate judges the same inventory that
    # gets published as the build's SBOM artifact.
    syft "dir:$TARGET" --quiet \
      --source-name "$(basename "$TARGET")" \
      -o cyclonedx-json="$OUT/sbom/sbom.cdx.json"
    grype "sbom:$OUT/sbom/sbom.cdx.json" --quiet \
      -o sarif="$RAW/grype.sarif" -o json="$RAW/grype.json"
    # Maven modules: Syft reads pom.xml as written, and versions managed by a
    # parent BOM (all of Spring Boot) come out UNKNOWN, so Grype can't match
    # them. Ask Maven itself for the resolved tree. A module counts as built
    # when it ships a wrapper (mvnw); sample poms without one are skipped.
    if [ "${MAVEN_SBOM:-auto}" != "off" ]; then
      find "$TARGET" -name mvnw -maxdepth 3 -not -path '*/node_modules/*' | while read -r mvnw; do
        mod=$(dirname "$mvnw"); rel=${mod#"$TARGET"}; rel=${rel#/}; tag=$(echo "${rel:-root}" | tr '/' '_')
        # Two tries: the wrapper downloads Maven itself, and CI networks flake.
        for try in 1 2; do
          (cd "$mod" && ./mvnw -q -B org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeBom \
              -DoutputFormat=json -DoutputName=bom-maven -DincludeTestScope=false) && break
          [ "$try" = 2 ] && { echo "Maven SBOM failed for ${rel:-root}; refusing to report a partial SCA" >&2; exit 1; }
          sleep 10
        done
        cp "$mod/target/bom-maven.json" "$OUT/sbom/sbom-maven-$tag.cdx.json"
        grype "sbom:$OUT/sbom/sbom-maven-$tag.cdx.json" --quiet -o sarif="$RAW/grype-maven-$tag.sarif"
        # A build SBOM has no file locations; point findings at the module's pom.
        python3 - "$RAW/grype-maven-$tag.sarif" "${rel:+$rel/}pom.xml" <<'PY'
import json, sys
path, uri = sys.argv[1], sys.argv[2]
doc = json.load(open(path))
for run in doc["runs"]:
    for r in run.get("results", []):
        for loc in r.get("locations", []):
            loc["physicalLocation"]["artifactLocation"]["uri"] = uri
json.dump(doc, open(path, "w"))
PY
      done
    fi
    ;;
  secrets)
    # Full history: a key added and deleted in the same PR is still leaked.
    CFG=(); [ -f "$TARGET/.gitleaks.toml" ] && CFG=(--config "$TARGET/.gitleaks.toml")
    gitleaks git "$TARGET" ${CFG[@]+"${CFG[@]}"} --redact --no-banner --exit-code 0 \
      --report-format sarif --report-path "$RAW/gitleaks.sarif"
    ;;
  *) echo "unknown step $STEP" >&2; exit 2 ;;
esac
echo "$STEP done -> $OUT"

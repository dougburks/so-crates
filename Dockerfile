FROM debian:13-slim AS zircolite-builder

ENV DEBIAN_FRONTEND=noninteractive

# Build-only stage: compiles the Zircolite venv (evtx/orjson have Rust
# extensions, lxml has a C extension - wheels on amd64 and arm64 today, the
# toolchains are the fallback) and Zircolite's own native flattening kernel
# (Cython), so the Rust toolchain, build-essential, dev headers, git and PDM
# never need to exist in the final runtime image. pip itself (~12MB) is
# uninstalled from the venv once the dependencies are in - nothing imports
# it at runtime, and the image never installs packages after build time.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    python3 \
    python3-venv \
    python3-dev \
    build-essential \
    rustc \
    cargo \
    libxml2-dev \
    libxslt1-dev \
    && rm -rf /var/lib/apt/lists/*

# Zircolite 4 installs with PDM from its own lock file (pdm.lock - every
# dependency pinned), not pip and a requirements.txt. PDM gets a venv of its
# own in /tmp, so it never lands in the one the final stage copies. Installing
# the project compiles the flattening kernel beside its source
# (zircolite/_flatten_native.*.so); ZIRCOLITE_REQUIRE_NATIVE=1 fails the build
# rather than silently falling back to the slower Python kernel. Most wheels
# on PyPI ship their native libraries with debug symbols; stripping them
# takes ~21MB off the venv. scripts/check_zircolite_venv.py, after the strip,
# confirms the venv's Python still loads the kernel and every native library
# (the final stage runs it again, against its own runtime libraries).
#
# The tag is checked against the commit it named when this version was
# tested: a tag can be moved to other code, a commit can't.
COPY scripts/check_zircolite_venv.py /tmp/check_zircolite_venv.py
RUN git clone --depth 1 --branch v4.11.0 \
    https://github.com/wagga40/Zircolite.git /usr/local/lib/zircolite && \
    { test "$(git -C /usr/local/lib/zircolite rev-parse HEAD)" = b5e15df09eb0e1eb9d812b36a11a8ecef97817e3 || \
      { echo "Zircolite's v4.11.0 tag no longer names the commit tested - check it before building" >&2; exit 1; }; } && \
    rm -rf /usr/local/lib/zircolite/.git && \
    python3 -m venv /tmp/pdm && \
    /tmp/pdm/bin/pip install --no-cache-dir pdm==2.29.8 && \
    python3 -m venv /usr/local/lib/zircolite-venv && \
    cd /usr/local/lib/zircolite && \
    VIRTUAL_ENV=/usr/local/lib/zircolite-venv PDM_CHECK_UPDATE=false ZIRCOLITE_REQUIRE_NATIVE=1 \
    /tmp/pdm/bin/pdm sync --prod && \
    /usr/local/lib/zircolite-venv/bin/pip uninstall -y pip && \
    find /usr/local/lib/zircolite-venv /usr/local/lib/zircolite/zircolite -name '*.so*' -type f \
    -exec strip --strip-unneeded {} + && \
    /usr/local/lib/zircolite-venv/bin/python3 /tmp/check_zircolite_venv.py && \
    rm -rf /tmp/pdm /root/.cache /usr/local/lib/zircolite/build \
    /usr/local/lib/zircolite/rules /usr/local/lib/zircolite/gui \
    /usr/local/lib/zircolite/pics /usr/local/lib/zircolite/tests \
    /usr/local/lib/zircolite/docs /usr/local/lib/zircolite/templates \
    /usr/local/lib/zircolite/tools /usr/local/lib/zircolite/README.md \
    /usr/local/lib/zircolite/CODE_OF_CONDUCT.md /usr/local/lib/zircolite/CONTRIBUTING.md \
    /usr/local/lib/zircolite/SECURITY.md /usr/local/lib/zircolite/Zircolite.spec \
    /usr/local/lib/zircolite/Taskfile.yml /usr/local/lib/zircolite/Dockerfile \
    /usr/local/lib/zircolite/pytest.ini /usr/local/lib/zircolite/pdm.lock \
    /usr/local/lib/zircolite/.pdm-python


FROM debian:13-slim AS resources-builder

ENV DEBIAN_FRONTEND=noninteractive

# Build-only stage: converts two of Security Onion's resource repos (raw
# per-rule YAML, most of it either Elasticsearch/Sigma-syntax query blocks
# SO-CRATES doesn't use, or verbose metadata alongside the one field SO-CRATES
# actually reads) into small gzip-compressed JSON indexes holding only the
# plain-English content - see playbook_lookup.py and ai_summary_lookup.py.
# python3-yaml and the raw YAML trees never need to exist in the final
# runtime image. It also downloads the pinned CyberChef release (see the
# last step of this stage), so the release zip and unzip stay out too.
#
# ca-certificates is required explicitly, not assumed from the base image -
# debian:13-slim (trixie) is still an actively-updated release, and a base
# image refresh with a leaner minbase can silently drop it, breaking this
# stage's git clones with "Problem with the SSL CA cert (path? access
# rights?)" (git/libcurl's message for a missing CA bundle file entirely,
# not an expired/invalid cert - this happened for real in CI).
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    python3 \
    python3-yaml \
    unzip \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 \
    https://github.com/Security-Onion-Solutions/securityonion-resources-playbooks.git \
    /tmp/playbooks-src

# Consolidates each detection type's individual-rule playbooks plus its
# single engine-wide fallback entry into one {rule_id: {...}, "_default":
# {...}} dict, gzip-compressed - one compressed index per type beats
# baking in ~58k separate small files: that many tiny files round up to
# at least one filesystem block each regardless of content size, and
# gzip compresses far better across many similar records at once than one
# tiny file at a time (see playbook_lookup.py's own comment on this).
# Category-tier playbooks are deliberately not baked in - only 3 files
# exist upstream and their category key doesn't match this app's own
# alert.category field, so the extra matching logic isn't worth it for
# the little it would add on top of the individual+engine tiers.
RUN mkdir -p /tmp/playbooks-out && python3 - <<'PY'
import gzip
import json
import os
import sys
import yaml

SRC = '/tmp/playbooks-src/public'
OUT = '/tmp/playbooks-out'

# python3-yaml's default yaml.safe_load() uses the pure-Python SafeLoader,
# not the C-accelerated one, even though Debian's package already bundles
# it - measured 13.6x faster on the real ~58k-file nids/individual/ tree
# (3.6min -> 16s natively). That gap is why this step looked hung under
# QEMU's linux/arm64 emulation in CI: pure-Python parsing of 58k tiny
# files, already slow natively, multiplied by emulation's own 5-20x
# CPU-bound slowdown, with zero progress output the entire time to show it
# was still working. CSafeLoader is present in the exact python3-yaml
# package this stage installs (confirmed directly, not assumed) - fall
# back to SafeLoader only if some future base image variant lacks it.
YamlLoader = getattr(yaml, 'CSafeLoader', yaml.SafeLoader)


def slim(entry):
    return {
        'name': entry.get('name', ''),
        'description': entry.get('description', ''),
        'questions': [
            {'question': q.get('question', ''), 'context': q.get('context', '')}
            for q in (entry.get('questions') or [])
        ],
    }


for detection_type, engine_file in (('nids', 'engine_nids.yaml'), ('sigma', 'engine_sigma.yaml')):
    index = {}
    individual_dir = os.path.join(SRC, detection_type, 'individual')
    filenames = [f for f in os.listdir(individual_dir) if f.endswith('.yaml')]
    for i, filename in enumerate(filenames, 1):
        rule_id = filename[:-len('.yaml')]
        with open(os.path.join(individual_dir, filename)) as f:
            entry = yaml.load(f, Loader=YamlLoader)
        index[rule_id] = slim(entry)
        if i % 5000 == 0 or i == len(filenames):
            print(f'  {detection_type}: {i}/{len(filenames)} individual playbooks converted')
            sys.stdout.flush()
    with open(os.path.join(SRC, detection_type, 'engine', engine_file)) as f:
        index['_default'] = slim(yaml.load(f, Loader=YamlLoader))
    out_path = os.path.join(OUT, f'{detection_type}.json.gz')
    with gzip.open(out_path, 'wt', encoding='utf-8') as f:
        json.dump(index, f)
    print(f'Baked {len(index)} {detection_type} playbook entries -> {out_path}')
PY

# AI-generated one-paragraph rule summaries - a different, much plainer kind
# of guidance than Playbooks above (one sentence of "what this rule detects"
# vs. a multi-question investigation checklist), from a different upstream
# repo/branch entirely. Rendered as a new field inline in the Alert Details
# section rather than its own collapsible section - see ai_summary_lookup.py
# and static/socrates.js's loadAiSummaryPlaceholders. Covers all three
# detection engines (nids/sigma/yara), unlike Playbooks which only covers
# nids/sigma upstream.
RUN git clone --depth 1 --branch generated-summaries-published --single-branch \
    https://github.com/Security-Onion-Solutions/securityonion-resources.git \
    /tmp/ai-summaries-src

# Each of the three source files is one big YAML dict keyed by rule
# ID/UUID/name, not one-file-per-rule like Playbooks above, so this needs no
# per-file directory walk - just slim each entry down to its Summary text
# (dropping Created-Date/Custom-Edited/Rule-Body-Hash/Ruleset/Updated-Date,
# unused here) and gzip the result. Entries are skipped if Reviewed is falsy
# or Summary is empty - defensive filtering for if upstream ever publishes an
# unreviewed row, though every entry is Reviewed:true today. Unlike
# Playbooks, there's no engine-wide "_default" fallback entry - an AI summary
# for the wrong rule would be actively misleading, and upstream doesn't
# publish one anyway.
RUN mkdir -p /tmp/ai-summaries-out && python3 - <<'PY'
import gzip
import json
import os
import yaml

SRC = '/tmp/ai-summaries-src/detections-ai'
OUT = '/tmp/ai-summaries-out'

YamlLoader = getattr(yaml, 'CSafeLoader', yaml.SafeLoader)

for detection_type, filename in (
    ('nids', 'suricata_summaries.yaml'),
    ('sigma', 'sigma_summaries.yaml'),
    ('yara', 'yara_summaries.yaml'),
):
    with open(os.path.join(SRC, filename)) as f:
        data = yaml.load(f, Loader=YamlLoader)
    index = {
        rule_id: entry.get('Summary', '').strip()
        for rule_id, entry in data.items()
        if entry.get('Reviewed') and (entry.get('Summary') or '').strip()
    }
    out_path = os.path.join(OUT, f'{detection_type}.json.gz')
    with gzip.open(out_path, 'wt', encoding='utf-8') as f:
        json.dump(index, f)
    print(f'Baked {len(index)} {detection_type} AI summary entries -> {out_path}')
PY

# YARA Forge rules, for baking into the image for air-gapped deployments
# (copied in by the final stage). Baked in gzip-compressed (measured:
# ~19MB -> 3MB) - see yara_analyzer.py's BAKED_IN_YARA_FILE/
# setup_yara_rules() for the matching decompress-on-read.
RUN mkdir -p /tmp/yara-rules-out && \
    curl -fsSL -o /tmp/yara-forge-full.zip \
    "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-full.zip" && \
    python3 -c "import zipfile; zipfile.ZipFile('/tmp/yara-forge-full.zip').extract('packages/full/yara-rules-full.yar', '/tmp/yara-forge-extract')" && \
    gzip -9 -c /tmp/yara-forge-extract/packages/full/yara-rules-full.yar > /tmp/yara-rules-out/yara-rules-full.yar.gz && \
    rm -rf /tmp/yara-forge-full.zip /tmp/yara-forge-extract

# Sigma rules (Zircolite JSON format), for baking into the image for
# air-gapped deployments (copied in by the final stage). Destination filenames must be windows.json.gz/linux.json.gz
# (not the upstream rules_*.json names) - sigma_analyzer.py's
# setup_sigma_rules() looks for '<ruleset>.json.gz' under BAKED_IN_SIGMA_DIR,
# keyed by the ZIRCOLITE_RULES_URLS dict keys ('windows'/'linux'), not by
# the source URL's own filename. Baked in gzip-compressed (measured:
# windows.json ~7.4MB -> 0.9MB) - see setup_sigma_rules() for the matching
# decompress-on-read.
RUN mkdir -p /tmp/sigma-rules-out && \
    curl -fsSL -o /tmp/windows.json \
    "https://raw.githubusercontent.com/wagga40/Zircolite-Rules-v2/main/rules_windows_merged.json" && \
    curl -fsSL -o /tmp/linux.json \
    "https://raw.githubusercontent.com/wagga40/Zircolite-Rules-v2/main/rules_linux.json" && \
    gzip -9 -c /tmp/windows.json > /tmp/sigma-rules-out/windows.json.gz && \
    gzip -9 -c /tmp/linux.json > /tmp/sigma-rules-out/linux.json.gz && \
    rm -f /tmp/windows.json /tmp/linux.json

# Downloads the pinned, checksum-verified CyberChef release - see
# scripts/fetch-cyberchef.sh for the pins and what it strips. Last in this
# stage so a CyberChef upgrade doesn't re-run the slow YAML conversions
# above.
COPY scripts/fetch-cyberchef.sh /tmp/fetch-cyberchef.sh
RUN sh /tmp/fetch-cyberchef.sh /tmp/cyberchef-out

# DB-IP's "IP to Country Lite" (CC BY 4.0), for the Traffic Map and the
# country: filter - see geo_lookup.py. DB-IP publishes it monthly under a
# dated name, so this takes the current month's, or last month's early in
# a month before the new one is out. Unpinned, like the playbooks: it's
# reference data, and scripts/build_geoip.py refuses a truncated or
# malformed file. Converted to a compact index (about 2 MB) so the CSV
# stays out of the runtime image.
COPY scripts/build_geoip.py /tmp/build_geoip.py
RUN mkdir -p /tmp/geoip-out && \
    for month in "$(date -u +%Y-%m)" "$(date -u -d "$(date -u +%Y-%m-01) -1 month" +%Y-%m)"; do \
        if curl -fsSL -o /tmp/dbip.csv.gz "https://download.db-ip.com/free/dbip-country-lite-${month}.csv.gz"; then \
            python3 /tmp/build_geoip.py /tmp/dbip.csv.gz /tmp/geoip-out/country.bin.gz "${month}" && break; \
        fi; \
    done && \
    test -s /tmp/geoip-out/country.bin.gz && \
    rm -f /tmp/dbip.csv.gz

FROM debian:13-slim

ENV DEBIAN_FRONTEND=noninteractive

# debian:13-slim's own repo only has Suricata 7.0.10, which is missing eve
# logging for several protocols this app supports (enip/ntp - no output
# module in 7.0.10 at all; websocket/pop3/mdns/ldap/arp - don't exist in
# 7.0.10's app-layer protocol list at all). Suricata 8 is available via
# Debian's own trixie-backports repo (8.0.8 as of 5.5.0, confirmed via
# packages.debian.org) - this mirrors the exact upgrade path validated on a
# real trixie install, rather than pulling in OISF's own third-party repo.
# suricata-update is pulled from backports too (1.3.8 vs. regular trixie's
# 1.3.4) - 1.3.8 fixes a real security issue (arbitrary file write via path
# traversal in rule archive extraction: OISF redmine #8633), not just a
# Suricata-8 compatibility nicety.
RUN echo "deb http://deb.debian.org/debian trixie-backports main" > /etc/apt/sources.list.d/trixie-backports.list && \
    apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    python3 \
    tcpdump \
    tshark \
    yara \
    file \
    libimage-exiftool-perl \
    libxml2 \
    && apt-get install -y --no-install-recommends -t trixie-backports suricata suricata-update \
    && rm -rf /var/lib/apt/lists/*

COPY --from=zircolite-builder /usr/local/lib/zircolite /usr/local/lib/zircolite
# Root-owned, like the rest of the image: the runtime user runs it, never
# writes to it
COPY --from=zircolite-builder /usr/local/lib/zircolite-venv /usr/local/lib/zircolite-venv
# The builder's check again, against this image's libraries: the builder has
# the development packages, so a library this slim image lacks only shows up here
COPY scripts/check_zircolite_venv.py /tmp/check_zircolite_venv.py
RUN /usr/local/lib/zircolite-venv/bin/python3 /tmp/check_zircolite_venv.py && \
    rm /tmp/check_zircolite_venv.py && \
    ln -s /usr/local/lib/zircolite/zircolite.py /usr/local/bin/zircolite.py

ENV DATA_DIR=/data
ENV BIND_ADDRESS=0.0.0.0
ENV PORT=8000
ENV PYTHONUNBUFFERED=1

WORKDIR /app
COPY config.py db.py models.py validators.py url_fetch.py storage.py analysis_cache.py email_analyzer.py samples.py suricata_analyzer.py suricata_sid_ranges.py yara_analyzer.py sigma_analyzer.py file_analyzer.py exif_analyzer.py ohmydebn_colors.py playbook_lookup.py ai_summary_lookup.py geo_lookup.py cyberchef.py stream_payload.py shark_analyzer.py shark_protocols.py pcap_subset.py findings.py traffic_map.py socrates.py socrates.html ./
COPY static/ static/
COPY docker-entrypoint.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

# Bake Suricata rules into image for air-gapped deployments
# Enable protocols that are disabled by default so their rules are included.
RUN python3 - <<'PY'
import re
with open('/etc/suricata/suricata.yaml', 'r') as f:
    content = f.read()
for proto in ('pgsql', 'modbus', 'dnp3', 'enip'):
    content = re.sub(
        rf'(?m)^(\s+{proto}:\s*\n(?:\s*#.*\n)*\s+)enabled:\s*no',
        r'\1enabled: yes',
        content
    )
with open('/etc/suricata/suricata.yaml', 'w') as f:
    f.write(content)
PY
# One static rules file per curated source (not a single merged
# suricata.rules) - lets an airgapped user toggle among whatever's baked
# in here entirely offline at runtime (see suricata_analyzer.py's
# rules-available/ library + _reconcile_suricata_sources()), instead of
# depending on suricata-update's own enable-source/disable-source state,
# which lives in a --data-dir with no relationship between this build-time
# image and the runtime /data volume. Reuses today's exact per-source
# merge mechanism (isolated scratch --data-dir with only one source
# enabled), just run once per curated slug instead of once overall.
#
# BAKED_IN_SURICATA_SOURCES (suricata_analyzer.py) deliberately excludes
# ipfire/dbl - measured as the single biggest space cost of the curated
# set (~51 of ~83 MiB, via its dataset:-based domain lists) and, being a
# content-filtering blocklist (ads/dating/gambling/social/streaming/etc.
# categories) rather than threat detection, would mostly just add alert
# noise on ordinary browsing traffic. It stays selectable for online users
# to fetch on demand via the Rules modal.
RUN mkdir -p /usr/share/suricata/rules-available && python3 - <<'PY'
import gzip
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, '/app')
from suricata_analyzer import BAKED_IN_SURICATA_SOURCES, _enable_source_args, _source_filename

ATTEMPTS = 3
SID = re.compile(r'\bsid\s*:\s*(\d+)')

# suricata-update adds Suricata's own bundled rules (decoder, stream,
# app-layer events...) to every output, so a source counts as baked only
# with rules of its own beyond those. REGRESSION: suricata-update exits 0
# when a fetch fails (HTTP 410 from abuse.ch's retired URLhaus feed), so
# the image shipped a "URLhaus" file of nothing but the bundled rules.
bundled_sids = set()
for name in os.listdir('/etc/suricata/rules'):
    if name.endswith('.rules'):
        with open(os.path.join('/etc/suricata/rules', name), encoding='utf-8', errors='replace') as f:
            bundled_sids.update(SID.findall(f.read()))


def own_rules(path):
    with open(path, encoding='utf-8', errors='replace') as f:
        return sum(1 for sid in SID.findall(f.read()) if sid not in bundled_sids)


for slug in BAKED_IN_SURICATA_SOURCES:
    # A few attempts each, a growing pause between them: one source's
    # server timing out mid-download failed a real CI build, which a
    # moment later fetched fine. Still a failed build, never an incomplete
    # bake, once they're spent.
    for attempt in range(1, ATTEMPTS + 1):
        scratch_data = tempfile.mkdtemp()
        scratch_out = tempfile.mkdtemp()
        try:
            # Populates the local source-index cache that enable-source resolves
            # slugs against - required for any slug not already in
            # suricata-update's own bundled index (e.g. the-hunters-ledger/open,
            # a much less common source than the long-established ones like
            # et/open). Without this, enable-source on a brand-new --data-dir
            # fails with a StopIteration deep in suricata-update's own
            # get_sources_from_dir() (empty/nonexistent index directory) for any
            # slug that isn't bundled - confirmed for real in CI. Mirrors
            # _fetch_single_source()'s equivalent runtime call in
            # suricata_analyzer.py exactly, just with check=True instead of a
            # swallowed failure - a build-time network hiccup should fail the
            # image build loudly, not silently ship an incomplete bake.
            subprocess.run(
                ['suricata-update', 'update-sources', '--data-dir', scratch_data],
                check=True,
            )
            # enable-source, or add-source with its URL for a source not in
            # suricata-update's index (ThreatDefence's)
            subprocess.run(
                ['suricata-update', *_enable_source_args(slug), '--data-dir', scratch_data],
                check=True,
            )
            # enable-source on a brand-new --data-dir always ALSO silently
            # auto-enables et/open as its own "default source" regardless of
            # what was actually requested - must be explicitly disabled again
            # for every other source, or this isolated single-source fetch
            # isn't actually isolated (verified: an unpatched fetch of
            # oisf/trafficid alone produced a merged file with et/open's full
            # ~52k rules mixed in, not just trafficid's 34).
            if slug != 'et/open':
                subprocess.run(
                    ['suricata-update', 'disable-source', 'et/open', '--data-dir', scratch_data],
                    check=True,
                )
            subprocess.run(
                ['suricata-update', '--no-test', '--suricata-conf', '/etc/suricata/suricata.yaml',
                 '--data-dir', scratch_data, '--output', scratch_out],
                check=True,
            )
            rules_path = os.path.join(scratch_out, 'suricata.rules')
            count = own_rules(rules_path)
            if not count:
                raise RuntimeError('no rules of its own beyond Suricata\'s bundled ones - its fetch failed')
            # Baked in gzip-compressed - plain-text Suricata rules compress
            # ~93% (measured 2026-09-25: ~84MB -> ~6MB across the baked-in
            # sources) - see
            # _seed_active_from_library() in suricata_analyzer.py for the
            # matching decompress-on-read.
            dest = f'/usr/share/suricata/rules-available/{_source_filename(slug)}.gz'
            with open(rules_path, 'rb') as f_in, gzip.open(dest, 'wb') as f_out:
                shutil.copyfileobj(f_in, f_out)
            print(f'Baked in {slug} ({count} rules of its own) -> {dest}', flush=True)
            break
        except (subprocess.CalledProcessError, RuntimeError, OSError) as e:
            if attempt == ATTEMPTS:
                sys.exit(f'Could not bake {slug} after {ATTEMPTS} attempts: {e}. If its feed is gone '
                         'for good, remove it from SURICATA_RULE_SOURCES in suricata_analyzer.py.')
            print(f'{slug}: attempt {attempt} failed ({e}) - trying again in {attempt * 20}s', flush=True)
            time.sleep(attempt * 20)
        finally:
            shutil.rmtree(scratch_data, ignore_errors=True)
            shutil.rmtree(scratch_out, ignore_errors=True)
PY

# YARA Forge and Sigma rules, baked in for air-gapped deployments - fetched
# and gzip-compressed in the resources-builder stage, so curl stays out of
# the runtime image. See yara_analyzer.py's BAKED_IN_YARA_FILE and
# sigma_analyzer.py's setup_sigma_rules() for the decompress-on-read.
COPY --from=resources-builder /tmp/yara-rules-out/yara-rules-full.yar.gz /usr/share/yara-rules/yara-rules-full.yar.gz
COPY --from=resources-builder /tmp/sigma-rules-out/windows.json.gz /usr/share/sigma-rules/windows.json.gz
COPY --from=resources-builder /tmp/sigma-rules-out/linux.json.gz /usr/share/sigma-rules/linux.json.gz

# Bake Security Onion Playbooks (investigation guidance) into image for
# air-gapped deployments - see the resources-builder stage above for how
# the raw ~125MB upstream YAML repo becomes these two small
# gzip-compressed indexes, and playbook_lookup.py for how they're read.
COPY --from=resources-builder /tmp/playbooks-out/ /usr/share/playbooks/

# Bake AI-generated rule summaries into the image the same way - see the
# resources-builder stage above and ai_summary_lookup.py.
COPY --from=resources-builder /tmp/ai-summaries-out/ /usr/share/ai-summaries/

# Bake CyberChef in so the pivot menu's CyberChef lookup works air-gapped -
# see the resources-builder stage above and cyberchef.py.
COPY --from=resources-builder /tmp/cyberchef-out/ /usr/share/cyberchef/

# IP-to-country data for the Traffic Map - see the resources-builder stage
# above and geo_lookup.py.
COPY --from=resources-builder /tmp/geoip-out/ /usr/share/geoip/

RUN mkdir -p /data && chown -R 1000:1000 /data

USER 1000:1000

VOLUME ["/data"]
EXPOSE 8000

ENTRYPOINT ["docker-entrypoint.sh"]

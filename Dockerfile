# Reproducible testbed for CEXVAL (counterexample-guided validation of LLM security patches).
#   git submodule update --init          # AI-SSD's sources must be in the checkout
#   docker build -t cexval .
#   docker run --rm -it --network none -v "$PWD:/cexval" cexval ./scripts/run_all.sh
# With the checkout mounted at /cexval, results-rerun/ lands on the host; the 30 GB work tree
# stays inside the container (/opt/cexval-work).
# Run it without a network: tcpdump's name lookups then fail at once instead of stalling
# (outside Docker, cexval isolates every run with `unshare -n` instead).
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive \
    CEXVAL_WORK=/opt/cexval-work \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /cexval
COPY scripts/setup.sh scripts/patch_libpcap_exact.py scripts/
RUN apt-get update -q && apt-get install -y -q --no-install-recommends sudo git ca-certificates python3 \
    && bash scripts/setup.sh && rm -rf /var/lib/apt/lists/*
COPY . /cexval
# AFL++ needs these when the host's core_pattern/governor cannot be changed from a container
ENV AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 CEXVAL_NO_NETNS=1
CMD ["bash"]

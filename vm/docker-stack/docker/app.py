"""
Nimbus Freight -- "Cluster Config Preview", the God capstone of
Cloudbreak Pipeline. A small internal tool lets ops paste a YAML
snippet and see how it would be parsed before it's rolled into a real
deployment manifest. It "uses our own fast parser" -- actually just
plain `yaml.load(data, Loader=yaml.Loader)`, PyYAML's full loader,
which happily honors `!!python/object/apply:` tags and will construct
and call arbitrary importable Python callables. A real, well-known
PyYAML misuse (CVE-class bug), not weakened for this box.

That RCE is the entry point for the box's actual headline: stealing
this pod's own auto-mounted ServiceAccount token and abusing a
deliberately over-privileged, narrowly-scoped Kubernetes RBAC grant
(`create` on rolebindings + `bind` on clusterroles, nothing else) to
self-escalate to cluster-admin -- scoped safely to this instance's own
namespace, see orchestrator/backends/k8s_backend.py's
_create_rbac_privesc_grant. Everything past the initial RCE happens
entirely in-cluster (the player's own payloads call
https://kubernetes.default.svc using the stolen token), exactly the
way a real attacker would pivot after landing RCE inside a pod -- no
extra published port needed for the k8s API at all.
"""
import os

import yaml
from flask import Flask, Response, render_template, request

from generate_flags import flag_for

SECRET = os.environ["CTF_SECRET"]

app = Flask(__name__)


def flag(n):
    return flag_for(SECRET, n)


@app.route("/")
def index():
    return render_template("index.html", flag1=flag(1))


@app.route("/docs")
def docs():
    return render_template("docs.html", flag2=flag(2))


@app.route("/about")
def about():
    return render_template("about.html", flag3=flag(3), pyyaml_version=yaml.__version__)


@app.route("/api/preview", methods=["POST"])
def preview():
    raw = request.get_data(as_text=True)
    try:
        # INTENTIONALLY VULNERABLE: the full, non-safe yaml.Loader --
        # honors !!python/object/apply: tags, i.e. arbitrary callable
        # construction. This is the box's entire RCE primitive.
        parsed = yaml.load(raw, Loader=yaml.Loader)
    except Exception as e:
        return {
            "error": str(e),
            # Flag 4: the verbose error leaks that this is the full
            # yaml.Loader, not yaml.SafeLoader -- the "own fast parser"
            # claim on the docs page was never true.
            "note": f"parser: yaml.Loader (the full loader, not SafeLoader) -- {flag(4)}",
        }, 400
    return {"parsed": repr(parsed)}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

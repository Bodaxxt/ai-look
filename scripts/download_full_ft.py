#!/usr/bin/env python3
"""Download + verify the Full Fine-Tuning explainer weights (3.1GB).

Weights are published as split parts in the GitHub Release `full-ft-v1`
(no HF token was available for a model repo). This script downloads the
parts, concatenates them, verifies the zip and model.safetensors SHA-256,
and extracts full_ft_model/ ready for vLLM / transformers.

Usage: python scripts/download_full_ft.py [--out DIR] [--parts N]
Then serve, e.g.: vllm serve DIR/full_ft_model --served-model-name ai-look-full-ft-qwen2.5-1.5b
and set AI_LOOK_FULLFT_BASE_URL=http://localhost:8000/v1 (opt-in; default
chain stays QLoRA Space -> Groq -> deterministic).
"""
from __future__ import annotations
import argparse, hashlib, pathlib, sys, urllib.request, zipfile

RELEASE = "https://github.com/Bodaxxt/ai-look/releases/download/full-ft-v1"
MODEL_SHA256 = "893e5d050d2a97704c1e96afca603973ffbb0776fd7cc771c03f0a1a5cbfe6ae"
MODEL_BYTES = 3087466808

def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="full-ft-download")
    ap.add_argument("--parts", type=int, default=119)
    args = ap.parse_args()
    out = pathlib.Path(args.out); out.mkdir(parents=True, exist_ok=True)
    zp = out / "ai-look-full-ft-explainer.zip"
    if not zp.exists():
        with zp.open("wb") as dst:
            for i in range(args.parts):
                url = f"{RELEASE}/ai-look-full-ft-explainer.zip.part{i:03d}"
                print("downloading", url, flush=True)
                with urllib.request.urlopen(url) as r:
                    while True:
                        chunk = r.read(8 << 20)
                        if not chunk: break
                        dst.write(chunk)
    with zipfile.ZipFile(zp) as z:
        bad = z.testzip()
        if bad: print("corrupt member:", bad); return 1
        z.extractall(out)
    model = out / "full_ft_model" / "model.safetensors"
    size = model.stat().st_size
    digest = sha256(model)
    print(f"model.safetensors bytes={size} sha256={digest}")
    if size != MODEL_BYTES or digest != MODEL_SHA256:
        print("HASH/SIZE MISMATCH — do not use these weights"); return 1
    print("OK verified. Serve with vLLM and set AI_LOOK_FULLFT_BASE_URL (opt-in).")
    return 0

if __name__ == "__main__":
    sys.exit(main())

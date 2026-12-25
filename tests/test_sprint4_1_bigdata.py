"""Sprint 4.1 big-data corpus: mapping, weak labels, dedup, leakage splits."""
from ml_bigdata import (
    CWE_TO_CLASS,
    PWN_CLASS_MAP,
    TAXONOMY,
    cap_per_class,
    config_train_records,
    deduplicate,
    exact_hash,
    split_for_group,
    template_hash,
    weak_label,
)


def _rec(source, source_id, cls, finding, split="train", weak=False):
    return {
        "source": source, "source_id": source_id, "group": source_id,
        "split": split, "class": cls, "cwe": None,
        "text_user": finding, "text_both": finding, "text_finding": finding,
        "weak": weak, "date": None,
    }


def test_cwe_mapping_is_explicit_and_in_taxonomy():
    assert CWE_TO_CLASS["CWE-89"] == "sqli"
    assert CWE_TO_CLASS["CWE-79"] == "xss"
    assert CWE_TO_CLASS["CWE-918"] == "ssrf"
    assert CWE_TO_CLASS["CWE-1021"] == "clickjacking"
    assert all(cls in TAXONOMY for cls in CWE_TO_CLASS.values())
    # Unmapped CWEs stay unmapped instead of inventing a label.
    assert "CWE-266" not in CWE_TO_CLASS


def test_pwn_mapping_excludes_ambiguous_and_general_process():
    assert PWN_CLASS_MAP["SQL Injection"] == "sqli"
    assert "Remote Code Execution (RCE)" not in PWN_CLASS_MAP
    assert "CTF Challenge Solving (General Process)" not in PWN_CLASS_MAP
    assert all(cls in TAXONOMY for cls in PWN_CLASS_MAP.values())


def test_weak_label_requires_exactly_one_explicit_class():
    assert weak_label("How do I prevent SQL injection in login forms?") == "sqli"
    assert weak_label("Explain XSS and CSRF defenses") is None  # ambiguous
    assert weak_label("How do I harden a Linux server?") is None  # no class named
    assert weak_label("") is None


def test_template_hash_masks_volatile_tokens():
    a = template_hash("XSS in product 1.2.3 via https://example.com/a?id=42 CVE-2024-1234")
    b = template_hash("XSS in product 9.9 via https://other.test/b?id=7 CVE-2025-9999")
    assert a == b
    assert exact_hash("Same  Text") == exact_hash("same text")


def test_split_for_group_is_deterministic_and_grouped():
    assert split_for_group("CVE-2024-1234") == split_for_group("CVE-2024-1234")
    splits = {split_for_group(f"CVE-2024-{i}") for i in range(200)}
    assert splits == {"train", "valid", "test"}


def test_deduplicate_exact_and_template_cap_with_source_priority():
    records = [
        _rec("fenrir", "w1", "xss", "Reflected XSS in search page version 1", weak=True),
        _rec("offseccyber", "o1", "xss", "Reflected XSS in search page version 1"),
        _rec("nvd", "n1", "xss", "Reflected XSS in search page version 2"),
        _rec("nvd", "n2", "xss", "Reflected XSS in search page version 3"),
        _rec("nvd", "n3", "sqli", "SQL injection in login query"),
    ]
    kept, stats = deduplicate(records, template_cap=2)
    kept_ids = {r["source_id"] for r in kept}
    # Exact duplicate: real-label source wins over weak source.
    assert "o1" in kept_ids and "w1" not in kept_ids
    # Template cluster capped at 2 for the xss template.
    assert stats["dropped_exact_duplicate"] == 1
    assert stats["dropped_template_cluster"] == 1
    assert "n3" in kept_ids


def test_cap_per_class_and_configs():
    records = []
    for i in range(30):
        records.append(_rec("nvd", f"n{i}", "xss", f"xss finding {i}"))
    for i in range(5):
        records.append(_rec("offseccyber", f"o{i}", "sqli", f"sqli finding {i}"))
    for i in range(3):
        records.append(_rec("fenrir", f"w{i}", "csrf", f"csrf finding {i}", weak=True))
    capped = cap_per_class(records, 10)
    assert sum(r["class"] == "xss" for r in capped) == 10
    assert len(config_train_records(records, "offseccyber_only")) == 5
    assert len(config_train_records(records, "weak_only")) == 3
    curated = config_train_records(records, "merged_curated")
    assert all(not r["weak"] for r in curated)
    curated_weak = config_train_records(records, "merged_curated_weak")
    assert len(curated_weak) == len(curated) + 3

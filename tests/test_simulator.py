from collections import Counter

import pytest

from phishguard.constants import LEGITIMATE, PHISHING
from phishguard.evaluation import split_dataset
from phishguard.simulator import (
    ALL_TEMPLATES,
    assert_reserved_domains,
    generate_dataset,
    make_attack,
    parse_pasted_message,
)


def test_dataset_has_enough_varied_bilingual_labeled_samples(dataset):
    assert len(dataset) >= 500
    assert len({sample["sample_id"] for sample in dataset}) == len(dataset)
    assert Counter(sample["label"] for sample in dataset) == {PHISHING: 300, LEGITIMATE: 300}
    assert Counter(sample["language"] for sample in dataset) == {"en": 300, "fa": 300}
    assert len(ALL_TEMPLATES) == 24
    assert any(sample["hard_case"] and sample["label"] == LEGITIMATE for sample in dataset)
    assert_reserved_domains(dataset)


def test_group_split_never_shares_near_duplicate_templates(dataset):
    train, test = split_dataset(dataset, test_size=0.25, random_state=42)
    train_groups = {sample["group_id"] for sample in train}
    test_groups = {sample["group_id"] for sample in test}
    assert train and test
    assert not train_groups & test_groups
    assert {sample["label"] for sample in train} == {PHISHING, LEGITIMATE}
    assert {sample["label"] for sample in test} == {PHISHING, LEGITIMATE}
    # All wording variants of a template remain on the same side.
    for template_id in {sample["template_id"] for sample in dataset}:
        locations = {
            "train" if sample in train else "test"
            for sample in dataset
            if sample["template_id"] == template_id
        }
        assert len(locations) == 1


def test_generator_rejects_non_documentation_ip_addresses():
    with pytest.raises(ValueError):
        assert_reserved_domains([{"sender": "it@university.example", "link_url": "https://8.8.8.8/login"}])


def test_attack_and_pasted_parser_are_local_in_memory_operations():
    attack = make_attack(language="fa")
    assert attack["label"] == PHISHING
    assert attack["language"] == "fa"
    parsed = parse_pasted_message(
        "From: security@university.example.evil.test\n"
        "Subject: Urgent\nEnter your password at https://login.evil.test/verify"
    )
    assert parsed["sender"].endswith("evil.test")
    assert parsed["link_url"].startswith("https://")
    assert parsed["language"] == "en"

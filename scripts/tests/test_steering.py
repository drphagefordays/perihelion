from __future__ import annotations

from perihelion.enrich import steering


def test_apply_steering_in_memory_does_not_mutate_originals():
    base_authors = [
        {"id": "adrian-tchaikovsky", "name": "Adrian Tchaikovsky", "tier": "watchlist", "tags": ["hard-sf"]},
        {"id": "muted-author", "name": "Muted Author", "tier": "muted", "tags": ["hard-sf"]},
    ]
    base_taste = {
        "tag_weights": {"hard-sf": {"label": "Hard SF", "weight": 1.0}},
        "discovery_focus": ["hard-sf"],
    }
    payload = {
        "active_vaults": 2,
        "discovery_focus": ["temporal-paradox", "hard-sf"],
        "tag_weights": {"hard-sf": 1.55, "temporal-paradox": 1.4},
        "authors": [
            {"id": "adrian-tchaikovsky", "name": "Adrian Tchaikovsky", "tier": "core", "tags": ["hard-sf"]},
            {"id": "muted-author", "name": "Muted Author", "tier": "core", "tags": ["hard-sf"]},
            {"id": "ted-chiang", "name": "Ted Chiang", "tier": "core", "tags": ["temporal-paradox"]},
        ],
    }

    eff_authors, eff_taste, stats = steering.apply_steering_in_memory(base_authors, base_taste, payload)
    assert stats["applied"] is True
    assert stats["authors_added"] == 1
    assert stats["weights_updated"] == 2

    # Originals MUST remain untouched (never persisted to public repo!)
    assert len(base_authors) == 2
    assert base_authors[0]["tier"] == "watchlist"
    assert base_taste["tag_weights"]["hard-sf"]["weight"] == 1.0
    assert base_taste["discovery_focus"] == ["hard-sf"]

    # Effective in-memory copies reflect steering and respect muted authors
    by_id = {a["id"]: a for a in eff_authors}
    assert by_id["adrian-tchaikovsky"]["tier"] == "core"
    assert by_id["muted-author"]["tier"] == "muted"
    assert "ted-chiang" in by_id
    assert eff_taste["tag_weights"]["hard-sf"]["weight"] == 1.55
    assert eff_taste["discovery_focus"] == ["temporal-paradox", "hard-sf"]


def test_apply_steering_ignores_empty_or_zero_vaults():
    base_authors = [{"id": "a", "name": "Author A", "tier": "core", "tags": []}]
    base_taste = {"tag_weights": {}, "discovery_focus": []}
    eff_a, eff_t, stats = steering.apply_steering_in_memory(base_authors, base_taste, {"active_vaults": 0})
    assert stats["applied"] is False
    assert eff_a == base_authors
    assert eff_t == base_taste

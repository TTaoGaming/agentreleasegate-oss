"""Seeded variant generation for an original synthetic arithmetic question."""

import random


ROUND_CHOICES = [2, 3, 4]
REP_CHOICES = [6, 8, 10, 12]
ECCENTRIC_SECONDS_CHOICES = [2, 3, 4]
PAUSE_SECONDS_CHOICES = [0, 1]
CONCENTRIC_SECONDS_CHOICES = [1, 2]


def generate(data):
    """Populate one deterministic, JSON-serializable question variant."""
    rng = random.Random(int(data["variant_seed"]))
    rounds = rng.choice(ROUND_CHOICES)
    reps = rng.choice(REP_CHOICES)
    eccentric_s = rng.choice(ECCENTRIC_SECONDS_CHOICES)
    pause_s = rng.choice(PAUSE_SECONDS_CHOICES)
    concentric_s = rng.choice(CONCENTRIC_SECONDS_CHOICES)
    total_tut_s = rounds * reps * (eccentric_s + pause_s + concentric_s)

    data["params"]["rounds"] = rounds
    data["params"]["reps"] = reps
    data["params"]["eccentric_s"] = eccentric_s
    data["params"]["pause_s"] = pause_s
    data["params"]["concentric_s"] = concentric_s
    data["correct_answers"]["total_tut_s"] = total_tut_s

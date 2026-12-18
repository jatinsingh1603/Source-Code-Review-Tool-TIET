"""Evaluation corpora: the registry, the verified local cache and the ground-truth layouts.

Owning epic: E36.

``registry`` names every corpus with its licence and distribution mode, ``cache`` materialises one
under ``eval.cache_dir`` with its checksum verified and its source and licence written beside it,
and ``layouts`` reads a directory's ground truth. ``python -m codekavach.eval.datasets`` lists,
materialises, verifies and counts them. This package imports nothing at import time.
"""

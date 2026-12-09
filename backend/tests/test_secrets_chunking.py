"""Secret-scanner command-line chunking (Windows 32k char limit)."""

from app.providers.secrets_provider import chunk_paths_for_command


def test_chunks_respect_command_budget_and_preserve_order():
    paths = [
        f"/mnt/c/Users/rafey/AppData/Local/Temp/reconforge/responses/body_{idx:04}.txt"
        for idx in range(200)
    ]
    chunks = chunk_paths_for_command(paths, max_chars=500)

    assert len(chunks) > 1
    flattened = [path for chunk in chunks for path in chunk]
    assert flattened == paths  # order preserved, nothing dropped
    for chunk in chunks:
        assert chunk  # no empty chunks
        assert sum(len(path) + 1 for path in chunk) <= 500 or len(chunk) == 1


def test_oversized_path_gets_its_own_chunk():
    long_path = "/mnt/c/" + ("x" * 1000)
    chunks = chunk_paths_for_command([long_path, "short.txt"], max_chars=100)
    assert [long_path] in chunks
    assert [path for chunk in chunks for path in chunk] == [long_path, "short.txt"]

import asyncio

import pytest

from services.pipeline import Job, Pipeline, RESUME_OVERLAP
from services.store import Store
from tests.test_live import SCOPE, GrowingBurp, SlowLLM, mk, wait_for


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "t.db")


async def scan(pipe, count=5000, offset=None, scope=SCOPE, use_llm=False):
    job = Job()
    await pipe.scan_burp(job, count, offset, scope, use_llm)
    assert job.status == "done", job.error
    return job


async def test_second_scan_reads_only_new_traffic(store):
    burp = GrowingBurp([mk(i) for i in range(100)])
    pipe = Pipeline(store, burp)
    assert (await scan(pipe)).fetched == 100
    burp.items += [mk(i) for i in range(100, 130)]
    job = await scan(pipe)
    assert job.start_offset == 100 - RESUME_OVERLAP
    assert job.fetched == 30 + RESUME_OVERLAP
    assert store.stats()["items_seen"] == 130


async def test_small_pulls_still_advance_and_say_more_remains(store):
    pipe = Pipeline(store, GrowingBurp([mk(i) for i in range(50)]))
    first = await scan(pipe, count=10)
    assert first.fetched == 10 and any("more history" in w for w in first.warnings)
    await scan(pipe, count=10)
    assert store.stats()["items_seen"] == 20
    for _ in range(3):
        last = await scan(pipe, count=10)
    assert store.stats()["items_seen"] == 50 and not last.warnings


@pytest.mark.parametrize("items", [
    [mk(i) for i in range(500, 540)],   # cleared and refilled
    [mk(i) for i in range(10)],         # same first item, but shorter
])
async def test_changed_history_starts_over(store, items):
    burp = GrowingBurp([mk(i) for i in range(40)])
    pipe = Pipeline(store, burp)
    await scan(pipe)
    burp.items = items
    job = await scan(pipe)
    assert job.start_offset == 0 and job.fetched == len(items)


async def test_scope_change_model_scan_and_from_start_reread(store):
    llm = SlowLLM(0)
    pipe = Pipeline(store, GrowingBurp([mk(i) for i in range(40)]), llm=llm)
    await scan(pipe)
    assert (await scan(pipe, scope=SCOPE + ["other:80"])).start_offset == 0
    job = await scan(pipe, use_llm=True)             # earlier scans ran without the model
    assert job.start_offset == 0 and len(llm.calls) == 40
    assert (await scan(pipe, use_llm=True)).start_offset == 20
    assert (await scan(pipe, offset=0, use_llm=True)).fetched == 40
    assert len(llm.calls) == 40                      # reviewed items are not sent twice
    store.clear_queue()
    assert (await scan(pipe, use_llm=True)).start_offset == 0


async def test_live_watch_resumes_and_remembers(store):
    burp = GrowingBurp([mk(i) for i in range(60)])
    pipe = Pipeline(store, burp)
    await scan(pipe)
    burp.items += [mk(i) for i in range(60, 65)]
    job = Job(mode="live", interval_seconds=0.02)
    task = asyncio.create_task(pipe.scan_burp(job, 0, None, SCOPE, False))
    await wait_for(lambda: job.next_offset == 65 and store.stats()["items_seen"] == 65)
    task.cancel()
    await task
    assert job.start_offset == 60 - RESUME_OVERLAP
    assert (await scan(pipe)).start_offset == 65 - RESUME_OVERLAP

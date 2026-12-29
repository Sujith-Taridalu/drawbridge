import gzip
from datetime import date
from pathlib import Path

import pytest

from drawbridge import feeds
from drawbridge.feeds import Epss, FeedError

FEEDS = Path(__file__).parents[2] / "samples" / "feeds"


def test_kev_from_file():
    kev = feeds.load_kev(str(FEEDS / "kev-sample.json"))
    assert set(kev) == {"CVE-2023-4911", "CVE-2023-44487", "CVE-2021-44228"}
    assert kev["CVE-2021-44228"] == date(2021, 12, 24)


def test_kev_tolerates_a_bad_due_date_but_keeps_the_entry():
    kev = feeds.parse_kev({"vulnerabilities": [{"cveID": "cve-2024-0001", "dueDate": "TBD"}, {"dueDate": "2024-01-01"}]})
    assert kev == {"CVE-2024-0001": None}


@pytest.mark.parametrize("document", [{}, [], {"vulnerabilities": None}])
def test_kev_rejects_the_wrong_shape(document):
    with pytest.raises((FeedError, TypeError)):
        feeds.parse_kev(document)


def test_epss_from_csv_file_returns_only_what_was_asked_for():
    scores = feeds.load_epss({"cve-2023-4911", "CVE-2099-0001"}, str(FEEDS / "epss-sample.csv"))
    assert scores == {"CVE-2023-4911": Epss(0.71, 0.986)}


def test_epss_from_gzipped_csv(tmp_path):
    path = tmp_path / "epss.csv.gz"
    path.write_bytes(gzip.compress((FEEDS / "epss-sample.csv").read_bytes()))
    assert feeds.load_epss({"CVE-2021-44228"}, str(path))["CVE-2021-44228"].score == 0.944


def test_epss_csv_rejects_garbage():
    with pytest.raises(FeedError):
        feeds.parse_epss_csv("cve,epss,percentile\nCVE-2024-1,not-a-number,0.5\n")


def test_epss_api_response_has_numbers_as_strings():
    document = {"status": "OK", "data": [{"cve": "CVE-2021-44228", "epss": "0.944", "percentile": "0.9999"}]}
    assert feeds.parse_epss_api(document) == {"CVE-2021-44228": Epss(0.944, 0.9999)}
    with pytest.raises(FeedError):
        feeds.parse_epss_api({"status": "ERROR"})


def test_epss_api_is_queried_in_batches(monkeypatch):
    requested = []

    def fake_fetch(url):
        requested.append(url)
        return b'{"data": []}'

    monkeypatch.setattr(feeds, "_fetch", fake_fetch)
    feeds.load_epss({f"CVE-2024-{n:04d}" for n in range(250)})
    assert len(requested) == 3  # 100 + 100 + 50
    assert all(url.startswith(feeds.EPSS_API_URL + "?") for url in requested)


def test_feeds_are_only_fetched_over_https():
    with pytest.raises(FeedError):
        feeds._fetch("http://example.com/kev.json")
    with pytest.raises(FeedError):
        feeds._fetch("file:///etc/passwd")

"""The dashboard's service worker must not precache the brand logos: they are the operator's to replace
outside the image, and a precached copy is never asked for again."""

import pytest

from dashboard import assert_logos_not_precached


def test_a_precache_manifest_without_brand_files_passes(tmp_path):
    (tmp_path / "sw.js").write_text(
        'precacheAndRoute([{url:"statics/favicon/og-image.png"},{url:"statics/index-abc.css"}])'
    )

    assert_logos_not_precached(tmp_path)


def test_a_precached_logo_fails_the_build(tmp_path):
    (tmp_path / "sw.js").write_text(
        'precacheAndRoute([{url:"statics/favicon/logo.png"},{url:"statics/favicon/logo-dark.png"}])'
    )

    with pytest.raises(RuntimeError, match="logo.png, statics/favicon/logo-dark.png"):
        assert_logos_not_precached(tmp_path)


@pytest.mark.parametrize(
    "file",
    [
        "android-chrome-192x192.png",
        "android-chrome-512x512.png",
        "apple-touch-icon.png",
        "mstile-150x150.png",
        "favicon.ico",
    ],
)
def test_a_precached_phone_icon_fails_the_build_too(tmp_path, file):
    (tmp_path / "sw.js").write_text(f'precacheAndRoute([{{url:"statics/favicon/{file}"}}])')

    with pytest.raises(RuntimeError, match=file):
        assert_logos_not_precached(tmp_path)


def test_icons_that_are_not_the_brand_are_still_precached(tmp_path):
    (tmp_path / "sw.js").write_text('precacheAndRoute([{url:"statics/favicon/something-else.png"}])')

    assert_logos_not_precached(tmp_path)


def test_a_missing_service_worker_is_not_an_error(tmp_path):
    # a build that produced no service worker has nothing to check
    assert_logos_not_precached(tmp_path)

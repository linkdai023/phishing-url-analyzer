from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import analyzer

from analyzer import (
    analyze,
    check_at_symbol,
    check_brand_impersonation,
    check_domain_age,
    check_free_hosting,
    check_http,
    check_ip_host,
    check_punycode,
    check_random_subdomain,
    check_sensitive_words,
    check_typosquatting,
)
from similarity import edit_distance


def test_http_triggers():
    result = check_http(urlsplit("http://example.com"))
    assert result is not None
    assert result.points == 15


def test_https_does_not_trigger():
    result = check_http(urlsplit("https://example.com"))
    assert result is None

def test_at_symbol_triggers():
    result = check_at_symbol(urlsplit("http://user@example.com"))
    assert result is not None
    assert result.points == 40

def test_at_symbol_does_not_trigger():

    result = check_at_symbol(urlsplit("https://example.com"))
    assert result is None

def test_ip_host_triggers():
    result = check_ip_host(urlsplit("http://192.168.1.1"))
    assert result is not None
    assert result.points == 30

def test_ip_host_does_not_trigger():
    result = check_ip_host(urlsplit("https://example.com"))
    assert result is None   
    
def test_analyze_combines_all_rules():
    result = analyze("http://192.168.1.1/login")
    assert result["risk_score"] == 45

def test_punycode_triggers():
    result = check_punycode(urlsplit("http://xn--example.com"))
    assert result is not None
    assert result.points == 30

def test_punycode_does_not_trigger():
    result = check_punycode(urlsplit("https://example.com"))
    assert result is None

def test_punycode_in_subdomain_triggers():
    result = check_punycode(urlsplit("https://www.xn--pple-43d.com"))
    assert result is not None

def test_brand_impersonation_triggers():
    result = check_brand_impersonation(urlsplit("http://paypal-secure.com"))
    assert result is not None
    assert result.points == 50

def test_brand_impersonation_triggers():
    result = check_brand_impersonation(urlsplit("http://paypal-verify.xyz"))
    assert result is not None
    assert result.points == 50

def test_brand_impersonation_does_not_trigger():
    result = check_brand_impersonation(urlsplit("https://paypal.com"))
    assert result is None

def test_brand_impersonation_does_not_trigger():
    result = check_brand_impersonation(urlsplit("https://example.com"))
    assert result is None

def test_brand_impersonation_dash_domain_triggers():
    result = check_brand_impersonation(urlsplit("https://paypal-verify.xyz"))
    assert result is not None


def test_official_brand_domain_does_not_trigger():
    result = check_brand_impersonation(urlsplit("https://www.paypal.com"))
    assert result is None

def test_brand_inside_longer_word_does_not_trigger():
    result = check_brand_impersonation(urlsplit("https://amazonaws.com"))
    assert result is None

def test_brand_owned_tld_does_not_trigger():
    result = check_brand_impersonation(urlsplit("https://cloud.microsoft"))
    assert result is None

def test_free_hosting_triggers():
    result = check_free_hosting(urlsplit("https://myblog.blogspot.com"))
    assert result is not None
    assert result.points == 20

def test_free_hosting_does_not_trigger():
    result = check_free_hosting(urlsplit("https://example.com"))
    assert result is None

def test_free_hosting_platform_homepage_does_not_trigger():
    result = check_free_hosting(urlsplit("https://www.blogspot.com"))
    assert result is None


def test_random_subdomain_hyphens_triggers():
    result = check_random_subdomain(urlsplit("https://g8zj1-iy5-wn7e-zn8rz.pages.dev"))
    assert result is not None


def test_random_subdomain_digits_triggers():
    result = check_random_subdomain(urlsplit("https://19263840.pages.dev"))
    assert result is not None


def test_readable_subdomain_does_not_trigger():
    result = check_random_subdomain(urlsplit("https://metmuseum.github.io"))
    assert result is None


def test_random_subdomain_ignores_registered_domain():
    # digits in the main domain (not the subdomain) should not count
    result = check_random_subdomain(urlsplit("https://www.shop12345.com"))
    assert result is None


def test_sensitive_word_in_subdomain_triggers():
    result = check_sensitive_words(urlsplit("https://wallet-login.pages.dev"))
    assert result is not None
    assert "wallet" in result.reason and "login" in result.reason


def test_sensitive_word_glued_to_other_text_triggers():
    result = check_sensitive_words(urlsplit("https://facebookteamhelp.blogspot.com"))
    assert result is not None


def test_no_sensitive_word_does_not_trigger():
    result = check_sensitive_words(urlsplit("https://metmuseum.github.io"))
    assert result is None


def test_sensitive_word_only_in_registered_domain_does_not_trigger():
    # the word must be in the subdomain; the registered domain is checked by other rules
    result = check_sensitive_words(urlsplit("https://www.securedrop.org"))
    assert result is None


# --- domain age -------------------------------------------------------------
# These tests never use the network. `monkeypatch` swaps the real RDAP lookup
# for a fake function, only for the duration of one test.

def fake_registered(days_ago):
    return lambda domain: datetime.now(timezone.utc) - timedelta(days=days_ago)


def test_brand_new_domain_triggers(monkeypatch):
    monkeypatch.setattr(analyzer, "fetch_registration_date", fake_registered(5))
    result = check_domain_age(urlsplit("https://micrsoft-login.com"))
    assert result is not None
    assert result.points == 30


def test_young_domain_gets_fewer_points(monkeypatch):
    monkeypatch.setattr(analyzer, "fetch_registration_date", fake_registered(100))
    result = check_domain_age(urlsplit("https://example.com"))
    assert result.points == 15


def test_old_domain_does_not_trigger(monkeypatch):
    monkeypatch.setattr(analyzer, "fetch_registration_date", fake_registered(3000))
    assert check_domain_age(urlsplit("https://example.com")) is None


def test_unknown_age_is_reported_but_adds_no_points(monkeypatch):
    monkeypatch.setattr(analyzer, "fetch_registration_date", lambda domain: None)
    result = check_domain_age(urlsplit("https://example.tg"))
    assert result is not None
    assert result.points == 0


def test_free_hosting_is_not_looked_up(monkeypatch):
    def must_not_be_called(domain):
        raise AssertionError("should not look up the age of a free hosting platform")
    monkeypatch.setattr(analyzer, "fetch_registration_date", must_not_be_called)
    assert check_domain_age(urlsplit("https://wallet-login.pages.dev")) is None


def test_ip_address_is_not_looked_up(monkeypatch):
    def must_not_be_called(domain):
        raise AssertionError("an IP address has no registration date")
    monkeypatch.setattr(analyzer, "fetch_registration_date", must_not_be_called)
    assert check_domain_age(urlsplit("http://192.168.1.1/login")) is None


# --- edit distance & typosquatting -------------------------------------------

def test_edit_distance_examples():
    assert edit_distance("cat", "cut") == 1            # replace
    assert edit_distance("steamconmmunity", "steamcommunity") == 1  # delete
    assert edit_distance("kitten", "sitting") == 3
    assert edit_distance("", "abc") == 3
    assert edit_distance("same", "same") == 0


def test_misspelled_brand_triggers():
    result = check_typosquatting(urlsplit("https://robiox.com.gr/login"))
    assert result is not None
    assert "roblox" in result.reason


def test_lookalike_digits_trigger():
    assert check_typosquatting(urlsplit("https://sh0pify12.com")) is not None


def test_typo_in_free_hosting_subdomain_triggers():
    assert check_typosquatting(urlsplit("https://tab-trezr-en.pages.dev")) is not None


def test_real_brand_domain_does_not_trigger():
    assert check_typosquatting(urlsplit("https://www.roblox.com")) is None


def test_common_word_near_a_brand_does_not_trigger():
    assert check_typosquatting(urlsplit("https://cloud.example.com")) is None
    assert check_typosquatting(urlsplit("https://example.com")) is None


# The gap between the two brand rules: the exact brand word on a domain
# that is not the brand's own. Typosquatting skips it (it is not a typo),
# so brand impersonation must catch it.

def test_exact_brand_with_extra_word_is_caught():
    assert check_brand_impersonation(urlsplit("https://roblox-login.com")) is not None


def test_exact_brand_with_foreign_suffix_is_caught():
    assert check_brand_impersonation(urlsplit("https://roblox.com.bz")) is not None


def test_official_domain_of_new_brand_is_not_flagged():
    assert check_brand_impersonation(urlsplit("https://www.roblox.com")) is None

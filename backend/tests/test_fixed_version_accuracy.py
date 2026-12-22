"""Unit tests for ecosystem-strict and branch-aware _fixed_for remediation selection."""

from app.vulnerabilities.provider import _fixed_for


def test_11_nuget_cases_fixed_version_accuracy():
    # 1. RestSharp 106.10.1 -> prerelease fix 106.11.8-alpha.0.13
    adv_restsharp = {
        "affected": [
            {
                "package": {"ecosystem": "NuGet", "name": "RestSharp"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "106.11.8-alpha.0.13"}]}],
            }
        ]
    }
    assert _fixed_for(adv_restsharp, "RestSharp", "nuget", "106.10.1") == "106.11.8-alpha.0.13"

    # 2. Microsoft.AspNet.Identity.Owin 2.2.3 -> 2.2.4
    adv_identity_owin = {
        "affected": [
            {
                "package": {"ecosystem": "NuGet", "name": "Microsoft.AspNet.Identity.Owin"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.2.4"}]}],
            }
        ]
    }
    assert _fixed_for(adv_identity_owin, "Microsoft.AspNet.Identity.Owin", "nuget", "2.2.3") == "2.2.4"

    # 3. Microsoft.Owin.Security.Cookies 4.2.0 -> 4.2.2
    adv_owin_cookies = {
        "affected": [
            {
                "package": {"ecosystem": "NuGet", "name": "Microsoft.Owin.Security.Cookies"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.2.2"}]}],
            }
        ]
    }
    assert _fixed_for(adv_owin_cookies, "Microsoft.Owin.Security.Cookies", "nuget", "4.2.0") == "4.2.2"

    # 4 & 11. System.IdentityModel.Tokens.Jwt & Microsoft.IdentityModel.JsonWebTokens 5.3.0 -> 5.7.0 (not 6.x/7.x)
    adv_jwt = {
        "affected": [
            {
                "package": {"ecosystem": "NuGet", "name": "System.IdentityModel.Tokens.Jwt"},
                "ranges": [
                    {"events": [{"introduced": "5.0.0"}, {"fixed": "5.7.0"}]},
                    {"events": [{"introduced": "6.0.0"}, {"fixed": "6.34.0"}]},
                    {"events": [{"introduced": "7.0.0"}, {"fixed": "7.1.2"}]},
                ],
            },
            {
                "package": {"ecosystem": "NuGet", "name": "Microsoft.IdentityModel.JsonWebTokens"},
                "ranges": [
                    {"events": [{"introduced": "5.0.0"}, {"fixed": "5.7.0"}]},
                    {"events": [{"introduced": "6.0.0"}, {"fixed": "6.34.0"}]},
                ],
            },
        ]
    }
    assert _fixed_for(adv_jwt, "System.IdentityModel.Tokens.Jwt", "nuget", "5.3.0") == "5.7.0"
    assert _fixed_for(adv_jwt, "Microsoft.IdentityModel.JsonWebTokens", "nuget", "5.3.0") == "5.7.0"

    # 5. System.Net.Http 4.0.0 -> 4.3.4
    adv_net_http = {
        "affected": [
            {
                "package": {"ecosystem": "NuGet", "name": "System.Net.Http"},
                "ranges": [{"events": [{"introduced": "4.0.0"}, {"fixed": "4.3.4"}]}],
            }
        ]
    }
    assert _fixed_for(adv_net_http, "System.Net.Http", "nuget", "4.0.0") == "4.3.4"

    # 6 & 7. System.IO.Packaging 6.0.0 -> 6.0.1 (must NOT return 9.0.0-rc.2.24473.5)
    adv_io_packaging = {
        "affected": [
            {
                "package": {"ecosystem": "NuGet", "name": "System.IO.Packaging"},
                "ranges": [
                    {"events": [{"introduced": "6.0.0"}, {"fixed": "6.0.1"}]},
                    {"events": [{"introduced": "8.0.0"}, {"fixed": "8.0.1"}]},
                    {"events": [{"introduced": "9.0.0-preview.1"}, {"fixed": "9.0.0-rc.2.24473.5"}]},
                ],
            }
        ]
    }
    assert _fixed_for(adv_io_packaging, "System.IO.Packaging", "nuget", "6.0.0") == "6.0.1"

    # 8, 9, 10. BouncyCastle 1.8.9 (legacy NuGet) must NOT return Java 1.78 or BouncyCastle.Cryptography 2.3.1
    adv_bouncycastle = {
        "affected": [
            {
                "package": {"ecosystem": "Maven", "name": "org.bouncycastle:bcprov-jdk18on"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.78"}]}],
            },
            {
                "package": {"ecosystem": "NuGet", "name": "BouncyCastle.Cryptography"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.3.1"}]}],
            },
        ]
    }
    assert _fixed_for(adv_bouncycastle, "BouncyCastle", "nuget", "1.8.9") == ""
    assert _fixed_for(adv_bouncycastle, "BouncyCastle.Cryptography", "nuget", "2.2.1") == "2.3.1"


def test_cross_ecosystem_isolation_for_other_ecosystems():
    adv = {
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "requests"},
                "ranges": [{"events": [{"introduced": "2.0.0"}, {"fixed": "2.31.0"}]}],
            },
            {
                "package": {"ecosystem": "npm", "name": "requests"},
                "ranges": [{"events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}]}],
            },
        ]
    }
    assert _fixed_for(adv, "requests", "pypi", "2.28.0") == "2.31.0"
    assert _fixed_for(adv, "requests", "npm", "1.0.0") == "1.2.0"
    assert _fixed_for(adv, "requests", "maven", "1.0.0") == ""

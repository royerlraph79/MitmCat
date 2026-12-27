# Resolving a user's country from TikTok traffic

Catalogue of every country/region signal found in a MitmCat capture of the
TikTok iOS app (`musical_ly` 48.3.0), with where each one comes from and how
reliable it is. Values below are from a real capture of a **Canada (CA)**
account, device uid `7639086120731870224`.

> Most signals in a normal capture describe the **device owner** (they ride on
> the app's own requests). To resolve *another* user's country you need that
> user's profile/author struct — see section F. Those bodies arrive as `ttzip`
> (zstd + a private dictionary) and are unreadable until the build that forces
> `Accept-Encoding: gzip`.

## A. Authoritative account country (the owner)

| Signal | Where | Example | Notes |
|---|---|---|---|
| `account_region` | request query (≈344×), user struct | `ca` | Registration country of the account. The canonical "this account is based in" value. |
| `X-Tt-Store-Region` + `X-Tt-Store-Region-Src` | request & response headers | `ca`, src `uid`/`did` | Region tied to the account (`src=uid`) or device (`src=did`). |
| `store_country` | `/passport/account/info/v2` body | `ca` | App Store / commerce country. |
| `country_code`, `localized_country_name` | `/tiktok/v1/plugin_config` body | `ca`, `Canada` | Human-readable owner country. |

## B. Device / system region (owner)

| Signal | Where | Example |
|---|---|---|
| `sys_region` | query (≈351×) | `CA` |
| `current_region` | query | `CA` |
| `op_region` | query | `CA` |
| `residence` | query | `CA` |
| `region` | query | `CA` |
| `X-Tt-App-Init-Region` | request header | `carrierregion=US;mccmnc=;sysregion=CA;appregion=CA` |
| `region_type` | query | `ov` (overseas, i.e. non-CN build) |

## C. Locale / timezone (owner, indirect but strong)

| Signal | Where | Example | Resolves to |
|---|---|---|---|
| `locale` / `language` / `app_language` / `preferred_language` | query & headers | `en_CA`, `en-CA` | CA |
| `tz_name` | query | `America/Toronto` | Canada (Eastern) |
| `tz_offset` / `timezone` | query | `-18000` / `-5` | EST |
| `Accept-Language` | request header | `en-CA,en-US;q=0.9` | CA |
| `X-Apple-I-Locale` / `X-Apple-I-Timezone` | request header | `en_CA` / `EST` | CA |
| `X-Apple-Store-Front` | request header | `143455-6` | **143455 = Canada** storefront (US is 143441) |
| `webcast_locale` / `webcast_language` | query | `en_CA` / `en` | CA |

## D. Network / geo-IP (owner)

| Signal | Where | Example | Notes |
|---|---|---|---|
| `X-Request-Ip` | response header | `142.120.170.140` | The device's public egress IP. Geo-IP it → country. The one true network-level resolver. |
| `Rpc-Persist-Pns-Region-1..3` | request header | `CA\|6251999\|6115047` | GeoNames IDs: **6251999 = Canada**, **6115047 = Québec**. Resolves country *and* province. |
| `X-Tt-App-Cdn-Region` | response header | `ca` | CDN edge region, follows the IP. |
| `X-Applog-Region` / `X-Applog-Region-Vgeo` | request header | `ca` / `row` | Analytics region. |
| `X-Tt-Geo` | response header | `ROW` | Coarse "rest-of-world" bucket, not a country. |

## E. NOT the user's country (traps)

These look geographic but describe TikTok's infrastructure or are unreliable:

- `idc`, `idc_region`, `X-Tt-Store-Idc`, `X-Tt-Oec-Real-Idc`, `X-Tlb-Idc` →
  **data-center** locations (`my`=Malaysia, `sg`=Singapore, `alisg`=Alibaba
  Singapore). This is where the request was served, not where the user is.
- `serverIPAddress` (HAR field) → the TikTok server's IP, not the user's.
- `region=va` seen in some SDK request bodies → a TikTok content-region token,
  not a country; trust `sys_region`/`account_region` instead.
- `carrierregion=US` inside `X-Tt-App-Init-Region` → derived from the SIM MCC;
  empty/misleading on Wi-Fi or eSIM. Prefer `sysregion`/`appregion`.
- `X-Tt-Geo=ROW` → coarse bucket only.

## F. Another user's country (the target — needs the decoded build)

A viewed profile's country lives in that user's struct, returned by:

- `/tiktok/user/profile/other/v1` — the profile screen (the "About this account → based in" value)
- `/tiktok/user/relation/user_info/v1` — relation/user info (fields present but often empty here)
- `/tiktok/v1/im/user/profile/` — chat profile
- author sub-structs inside `/aweme/v1/aweme/post/`, stories, comments, live

Fields in that struct (confirmed names from a decoded `user_info/v1` body):

| Field | Meaning |
|---|---|
| `account_region` | the other user's registration country — **primary** |
| `region` | their content region — fallback |
| `language` | weak hint |
| `commerce_user_info.region` | business/creator accounts |

In the pre-fix capture these are `ttzip` and unreadable; after forcing gzip they
decode like any other body.

## Separating "me" from others

- **Me** = user object with `uid == 7639086120731870224`; country `ca`.
- **Other profile** = any other `uid`; its country = `account_region` (fallback
  `region`).
- The owner's country also appears on every request (`account_region=ca`), so a
  request-side value always describes the device owner, never the profile being
  viewed. Only a value inside a **response user struct** describes that user.

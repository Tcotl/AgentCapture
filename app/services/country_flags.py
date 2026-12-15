"""Country flag helpers for IP geography.

The geo providers return localized country names (zh-CN), and two of the
keyless fallbacks also return an ISO 3166-1 alpha-2 code. Displaying a flag
next to the country/region keeps every geo badge consistent without adding
an external image/CDN dependency: the flag is the Unicode regional-indicator
pair derived from the ISO code, with a name→code table for providers that
only return a country name.
"""
from __future__ import annotations

_ALIASES: dict[str, tuple[str, ...]] = {
    "AE": ("阿联酋", "阿拉伯联合酋长国", "United Arab Emirates", "UAE"),
    "AF": ("阿富汗", "Afghanistan"),
    "AL": ("阿尔巴尼亚", "Albania"),
    "AM": ("亚美尼亚", "Armenia"),
    "AO": ("安哥拉", "Angola"),
    "AR": ("阿根廷", "Argentina"),
    "AT": ("奥地利", "Austria"),
    "AU": ("澳大利亚", "澳洲", "Australia"),
    "AZ": ("阿塞拜疆", "Azerbaijan"),
    "BA": ("波黑", "波斯尼亚和黑塞哥维那", "Bosnia and Herzegovina"),
    "BD": ("孟加拉国", "孟加拉", "Bangladesh"),
    "BE": ("比利时", "Belgium"),
    "BG": ("保加利亚", "Bulgaria"),
    "BH": ("巴林", "Bahrain"),
    "BO": ("玻利维亚", "Bolivia"),
    "BR": ("巴西", "Brazil"),
    "BY": ("白俄罗斯", "Belarus"),
    "CA": ("加拿大", "Canada"),
    "CH": ("瑞士", "Switzerland"),
    "CL": ("智利", "Chile"),
    "CN": ("中国", "中华人民共和国", "China", "People's Republic of China"),
    "CO": ("哥伦比亚", "Colombia"),
    "CR": ("哥斯达黎加", "Costa Rica"),
    "CU": ("古巴", "Cuba"),
    "CY": ("塞浦路斯", "Cyprus"),
    "CZ": ("捷克", "Czechia", "Czech Republic"),
    "DE": ("德国", "Germany"),
    "DK": ("丹麦", "Denmark"),
    "DO": ("多米尼加", "Dominican Republic"),
    "DZ": ("阿尔及利亚", "Algeria"),
    "EC": ("厄瓜多尔", "Ecuador"),
    "EE": ("爱沙尼亚", "Estonia"),
    "EG": ("埃及", "Egypt"),
    "ES": ("西班牙", "Spain"),
    "ET": ("埃塞俄比亚", "Ethiopia"),
    "FI": ("芬兰", "Finland"),
    "FR": ("法国", "France"),
    "GB": ("英国", "联合王国", "大不列颠", "United Kingdom", "UK", "Great Britain"),
    "GE": ("格鲁吉亚", "Georgia"),
    "GH": ("加纳", "Ghana"),
    "GR": ("希腊", "Greece"),
    "GT": ("危地马拉", "Guatemala"),
    "HK": ("中国香港", "香港", "Hong Kong", "Hong Kong SAR"),
    "HR": ("克罗地亚", "Croatia"),
    "HU": ("匈牙利", "Hungary"),
    "ID": ("印度尼西亚", "印尼", "Indonesia"),
    "IE": ("爱尔兰", "Ireland"),
    "IL": ("以色列", "Israel"),
    "IN": ("印度", "India"),
    "IQ": ("伊拉克", "Iraq"),
    "IR": ("伊朗", "Iran"),
    "IS": ("冰岛", "Iceland"),
    "IT": ("意大利", "Italy"),
    "JM": ("牙买加", "Jamaica"),
    "JO": ("约旦", "Jordan"),
    "JP": ("日本", "Japan"),
    "KE": ("肯尼亚", "Kenya"),
    "KG": ("吉尔吉斯斯坦", "Kyrgyzstan"),
    "KH": ("柬埔寨", "Cambodia"),
    "KR": ("韩国", "南韩", "South Korea", "Korea", "Republic of Korea"),
    "KW": ("科威特", "Kuwait"),
    "KZ": ("哈萨克斯坦", "Kazakhstan"),
    "LA": ("老挝", "Laos"),
    "LB": ("黎巴嫩", "Lebanon"),
    "LK": ("斯里兰卡", "Sri Lanka"),
    "LT": ("立陶宛", "Lithuania"),
    "LU": ("卢森堡", "Luxembourg"),
    "LV": ("拉脱维亚", "Latvia"),
    "MA": ("摩洛哥", "Morocco"),
    "MD": ("摩尔多瓦", "Moldova"),
    "ME": ("黑山", "Montenegro"),
    "MK": ("北马其顿", "马其顿", "North Macedonia", "Macedonia"),
    "MM": ("缅甸", "Myanmar", "Burma"),
    "MN": ("蒙古", "Mongolia"),
    "MO": ("中国澳门", "澳门", "Macao", "Macau"),
    "MT": ("马耳他", "Malta"),
    "MX": ("墨西哥", "Mexico"),
    "MY": ("马来西亚", "Malaysia"),
    "NG": ("尼日利亚", "Nigeria"),
    "NL": ("荷兰", "Netherlands", "Holland"),
    "NO": ("挪威", "Norway"),
    "NP": ("尼泊尔", "Nepal"),
    "NZ": ("新西兰", "New Zealand"),
    "OM": ("阿曼", "Oman"),
    "PA": ("巴拿马", "Panama"),
    "PE": ("秘鲁", "Peru"),
    "PH": ("菲律宾", "Philippines"),
    "PK": ("巴基斯坦", "Pakistan"),
    "PL": ("波兰", "Poland"),
    "PR": ("波多黎各", "Puerto Rico"),
    "PT": ("葡萄牙", "Portugal"),
    "PY": ("巴拉圭", "Paraguay"),
    "QA": ("卡塔尔", "Qatar"),
    "RO": ("罗马尼亚", "Romania"),
    "RS": ("塞尔维亚", "Serbia"),
    "RU": ("俄罗斯", "俄罗斯联邦", "Russia", "Russian Federation"),
    "SA": ("沙特阿拉伯", "沙特", "Saudi Arabia"),
    "SE": ("瑞典", "Sweden"),
    "SG": ("新加坡", "Singapore"),
    "SI": ("斯洛文尼亚", "Slovenia"),
    "SK": ("斯洛伐克", "Slovakia"),
    "SY": ("叙利亚", "Syria"),
    "TH": ("泰国", "Thailand"),
    "TN": ("突尼斯", "Tunisia"),
    "TR": ("土耳其", "Turkey", "Türkiye"),
    "TW": ("中国台湾", "台湾", "Taiwan"),
    "TZ": ("坦桑尼亚", "Tanzania"),
    "UA": ("乌克兰", "Ukraine"),
    "UG": ("乌干达", "Uganda"),
    "US": ("美国", "United States", "United States of America", "USA", "America"),
    "UY": ("乌拉圭", "Uruguay"),
    "UZ": ("乌兹别克斯坦", "Uzbekistan"),
    "VE": ("委内瑞拉", "Venezuela"),
    "VN": ("越南", "Vietnam", "Viet Nam"),
    "ZA": ("南非", "South Africa"),
}

_CODE_OVERRIDES = {"UK": "GB", "EL": "GR"}


def _normalize(value: str) -> str:
    return " ".join((value or "").split()).casefold()


_NAME_TO_CODE = {
    _normalize(alias): code
    for code, aliases in _ALIASES.items()
    for alias in aliases
}


def country_code_for_name(country: str) -> str:
    """ISO alpha-2 code for a localized country name, or an empty string."""
    return _NAME_TO_CODE.get(_normalize(country), "")


def flag_emoji(country_code: str) -> str:
    """Unicode flag for an ISO alpha-2 code (empty when the code is invalid)."""
    code = (country_code or "").strip().upper()
    code = _CODE_OVERRIDES.get(code, code)
    if len(code) != 2 or not code.isalpha():
        return ""
    return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in code)


def country_flag(country: str, country_code: str = "") -> str:
    """Flag for a provider's country name, preferring its ISO code."""
    return flag_emoji(country_code) or flag_emoji(country_code_for_name(country))


def country_name_en(country_code: str, fallback: str = "") -> str:
    """English display name for an ISO code; avoids leaking zh region names."""
    code = (country_code or "").strip().upper()
    code = _CODE_OVERRIDES.get(code, code)
    for alias in _ALIASES.get(code, ()):
        if all(ord(ch) < 128 for ch in alias):
            return alias
    return fallback or code

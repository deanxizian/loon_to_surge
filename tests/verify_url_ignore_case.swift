// macOS: swift tests/verify_url_ignore_case.swift
// Compare Foundation/ICU ignore-case options with the emitted scoped modifier.
import Foundation

let patterns = [
    #"^https:\/\/api\.example\.com\/(Ads|Banner)/(\d+)$"#,
    #"^https:\/\/api\.example\.com\/ads\b"#,
    #"^https:\/\/api\.example\.com\/(?<item>ads|banner)\?key=(\w+)$"#,
    #"^https:\/\/api\.example\.com\/(?i:ads)/(?-i:Exact)$"#,
    #"^https:\/\/api\.example\.com\/café$"#,
]
let urls = [
    "https://api.example.com/Ads/12", "HTTPS://API.EXAMPLE.COM/bANNER/34",
    "https://api.example.com/other/12", "https://other.example.com/Ads/12",
    "https://api.example.com/ads", "https://api.example.com/ADS?key=X",
    "https://api.example.com/ADSERVER", "https://api.example.com/ADS/Exact",
    "https://api.example.com/ADS/exact", "https://api.example.com/CAFÉ",
    "https://api.example.com/ads\nhttps://other.example.com/banner",
]
var comparisons = 0
for pattern in patterns {
    let original = try NSRegularExpression(pattern: pattern, options: [.caseInsensitive])
    let converted = try NSRegularExpression(pattern: "(?i:\(pattern))")
    for url in urls {
        let range = NSRange(url.startIndex..., in: url)
        let before = original.matches(in: url, range: range)
        let after = converted.matches(in: url, range: range)
        precondition(before.count == after.count, "Match count changed: \(pattern), \(url)")
        for (left, right) in zip(before, after) {
            precondition(left.numberOfRanges == right.numberOfRanges, "Capture count changed")
            for group in 0..<left.numberOfRanges {
                precondition(left.range(at: group) == right.range(at: group), "Capture changed")
            }
        }
        comparisons += 1
    }
}
print("Foundation/ICU ignore-case equivalence: \(comparisons) comparisons passed.")

// Use the actual serialized expressions, including Surge's scoped /i modifier.
let cases: [(String, String, String, [String], [String])] = [
    ("航旅纵横去广告", "URL-REGEX,\"", "\",REJECT",
     ["https://startup.umetrip.com/gateway/api/umetrip/native", "http://discardrp.umetrip.com/gateway/api/umetrip/native"],
     ["htt://startup.umetrip.com/gateway/api/umetrip/native"]),
    ("航旅纵横去广告", "pattern=", ", script-path=",
     ["https://114.115.217.129/gateway/api/umetrip/native", "http://HOME.UMETRIP.COM/gateway/api/umetrip/native"],
     ["http://114.115.217.129/other", "https://other.example/home.umetrip.com/gateway/api/umetrip/native",
      "http://114.115.217.129.example.net/gateway/api/umetrip/native"]),
    ("可莉广告过滤器", "(?i:^https?:\\/\\/sfo\\.", " data-type=",
     ["https://sfo.mddcloud.com.cn/api/v2/sfo/popup_displays", "http://sfo.mddcloud.com.cn/api/v2/sfo/popup_display"],
     ["https://other.example/api/v2/sfo/popup_displays"])
]
var checks = 0
for (name, start, end, hits, misses) in cases {
    let text = try String(contentsOfFile: "Surge/\(name).sgmodule", encoding: .utf8)
    guard let line = text.components(separatedBy: "\n").first(where: { $0.contains(start) && $0.contains(end) }),
          let begin = line.range(of: start), let stop = line.range(of: end) else {
        fatalError("Missing reviewed URL expression in \(name)")
    }
    let pattern = String(line[(start.hasPrefix("(?i:") ? begin.lowerBound : begin.upperBound)..<stop.lowerBound])
    let regex = try NSRegularExpression(pattern: pattern)
    for url in hits + misses {
        let matched = regex.firstMatch(in: url, range: NSRange(url.startIndex..., in: url)) != nil
        precondition(matched == hits.contains(url), "\(name) unexpected match result for \(url)")
        checks += 1
    }
}
print("Reviewed URL patterns passed \(checks) checks.")

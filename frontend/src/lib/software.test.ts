import { describe, expect, test } from "vitest";
import { parseSoftware } from "./software";

describe("parseSoftware", () => {
  test("lines, with a header, quotes and an optional version", () => {
    expect(
      parseSoftware('Vendor,Product,Version\r\n"Fortinet", FortiOS ,7.4.4\n\nMicrosoft;Exchange Server\nnonsense'),
    ).toEqual({
      items: [
        { vendor: "Fortinet", product: "FortiOS", version: "7.4.4" },
        { vendor: "Microsoft", product: "Exchange Server", version: "" },
      ],
      ignored: 1,
    });
  });

  test("CycloneDX: package URLs, CPEs and nested components; OS packages are counted as ignored", () => {
    const doc = {
      bomFormat: "CycloneDX",
      components: [
        { purl: "pkg:npm/%40angular/core@17.0.1", version: "17.0.1" },
        { purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar" },
        { cpe: "cpe:2.3:a:f5:nginx_plus:37.1.0:*:*:*:*:*:*:*", components: [{ purl: "pkg:pypi/requests@2.31.0" }] },
        { purl: "pkg:deb/debian/openssl@3.0.1", version: "3.0.1" },
        { purl: "pkg:npm/%E0%A4%A@1" },
        null,
      ],
    };
    expect(parseSoftware(JSON.stringify(doc))).toEqual({
      items: [
        { vendor: "npm", product: "@angular/core", version: "17.0.1" },
        { vendor: "maven", product: "org.apache.logging.log4j:log4j-core", version: "2.14.1" },
        { vendor: "f5", product: "nginx_plus", version: "37.1.0" },
        { vendor: "pypi", product: "requests", version: "2.31.0" },
      ],
      ignored: 2,
    });
    expect(parseSoftware("{broken")).toEqual({ items: [], ignored: 0 });
  });
});

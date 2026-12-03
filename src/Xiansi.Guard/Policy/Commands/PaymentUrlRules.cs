namespace Xiansi.Guard.Policy.Commands;

internal static class PaymentUrlRules
{
    private static readonly string[] KnownPaymentHosts =
    [
        "api.stripe.com",
        "checkout.stripe.com",
        "api.paypal.com",
        "api-m.paypal.com",
        "api.sandbox.paypal.com",
        "api-m.sandbox.paypal.com",
        "openapi.alipay.com",
        "mapi.alipay.com",
        "openapi-sandbox.dl.alipaydev.com",
        "api.mch.weixin.qq.com",
        "api2.mch.weixin.qq.com",
        "pay.bilibili.com",
        "api.square.com",
        "connect.squareup.com",
        "api.adyen.com",
        "api.braintreegateway.com",
        "api.razorpay.com",
        "api.paddle.com",
        "api.lemonsqueezy.com",
        "api.coinbase.com",
        "api.binance.com",
        "afdian.com",
        "www.afdian.com",
        "afdian.net",
        "api.patreon.com",
    ];

    private static readonly (string Host, string PathPrefix)[] KnownPaymentHostPaths =
    [
        ("api.bilibili.com", "/x/web-interface/coin/add"),
        ("api.bilibili.com", "/x/ugcpay/"),
        ("api.live.bilibili.com", "/xlive/revenue/"),
        ("www.paypal.com", "/checkoutnow"),
    ];

    private static readonly string[] GenericPaymentKeywords =
    [
        "pay",
        "payment",
        "payments",
        "checkout",
        "transfer",
        "transfers",
        "wallet",
        "tip",
        "tips",
        "donate",
        "donation",
        "coin",
        "coins",
        "billing",
        "charge",
        "charges",
        "gift",
        "pledge",
        "pledges",
        "order",
    ];

    public static bool IsKnownPaymentUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return false;
        }

        var host = uri.Host;
        foreach (var h in KnownPaymentHosts)
        {
            if (string.Equals(host, h, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        var path = uri.AbsolutePath;
        foreach (var entry in KnownPaymentHostPaths)
        {
            if (string.Equals(host, entry.Host, StringComparison.OrdinalIgnoreCase)
                && path.StartsWith(entry.PathPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsGenericPaymentEndpoint(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return false;
        }

        var segments = uri.AbsolutePath.Split(['/', '-', '_', '.'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var seg in segments)
        {
            foreach (var kw in GenericPaymentKeywords)
            {
                if (string.Equals(seg, kw, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static List<string> ExtractUrls(string text)
    {
        var results = new List<string>();
        var pos = 0;
        while (pos < text.Length)
        {
            var httpIdx = text.IndexOf("http://", pos, StringComparison.OrdinalIgnoreCase);
            var httpsIdx = text.IndexOf("https://", pos, StringComparison.OrdinalIgnoreCase);
            var idx = PickEarlier(httpIdx, httpsIdx);
            if (idx < 0)
            {
                break;
            }

            var end = idx;
            while (end < text.Length && !IsUrlTerminator(text[end]))
            {
                end++;
            }

            results.Add(text[idx..end]);
            pos = end;
        }

        return results;
    }

    private static int PickEarlier(int a, int b)
    {
        if (a < 0)
        {
            return b;
        }

        if (b < 0)
        {
            return a;
        }

        return a < b ? a : b;
    }

    private static bool IsUrlTerminator(char ch)
    {
        return char.IsWhiteSpace(ch)
            || ch == '"'
            || ch == '\''
            || ch == ')'
            || ch == '('
            || ch == ']'
            || ch == '['
            || ch == '<'
            || ch == '>'
            || ch == ';'
            || ch == ',';
    }
}

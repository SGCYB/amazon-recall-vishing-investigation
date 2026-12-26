# A Christmas Morning Voicemail and a Fake Amazon Recall

`Vishing` `Credential Phishing` `Social Engineering` `Amazon Impersonation`

**MITRE ATT&CK** [`T1598.004 Spearphishing Voice`](https://attack.mitre.org/techniques/T1598/004/) [`T1684.001 Impersonation`](https://attack.mitre.org/techniques/T1684/001/) [`T1056.003 Web Portal Capture (attempted)`](https://attack.mitre.org/techniques/T1056/003/)

## Is amzrkt[.]com a scam?

**Yes, this is a scam.** The recall voicemail about order 118-364-51247853155 didn’t come from Amazon, and the promised refund isn’t real.

This is **vishing**, a form of phishing that uses calls or voicemails to trick people into sharing sensitive information. If you interacted with this site in any way, visit the [How to Protect Yourself](#how-to-protect-yourself) section.

## What Happened

> “Please stop using the item immediately.”

At 8:01 a.m. EST on Christmas morning, I received a voicemail from someone claiming to be with the Amazon Safety Team. The caller gave me a 17-digit order number, spelled out a website and offered a full refund.

In 37 seconds, they never told me **what I was supposed to stop using**.

<p align="center">
  <img src="assets/voicemail-screen.png" width="360" alt="December 25 voicemail at 8:01 AM. The phone transcript shows a recall warning, an order number and directions to visit amzrkt[.]com for a refund.">
</p>
<p align="center"><em>Figure 1. My phone’s automatic transcript of the voicemail. I cropped out the caller ID.</em></p>

I searched for the order number, `11836451247853155`. [Someone else had reported it](https://www.bbb.org/scamtracker/lookupscam/1491307) weeks earlier. Their voicemail sent them to a different website.

So where would mine take me?

## How I Investigated It

I checked [Verisign’s registration record](https://rdap.verisign.com/com/v1/domain/amzrkt.com) for `amzrkt[.]com`, the address in the voicemail. The domain was registered at 8:02 p.m. EST on December 24, 2026. It was **about 12 hours old** when I got the call.

I opened the site in an isolated virtual machine and used Burp Suite to record what my browser sent and received. **In Chrome’s normal desktop view, I ended up on Google.** Had I only visited the site from a desktop or laptop, I would have missed the fake Amazon sign-in page entirely.

In Chrome’s mobile view, the same address showed a “Verify you are human” checkbox. I wanted to know what happened when I clicked it.

![The checkbox on amzrkt[.]com, the highlighted Location header in Burp and the imitation Amazon sign-in page on kklr[.]eu[.]cc.](assets/verification-to-signin.png)

<p align="center"><em>Figure 2. The red box highlights the Location header that sent my browser from AMZRKT to KKLR.</em></p>

One click took me to `kklr[.]eu[.]cc`. The page looked like Amazon’s sign-in screen. I still had no idea which product I was supposed to stop using.

## What I Found

### What did the checkbox actually do?

One detail gave the page away. Under the Cloudflare branding was a “Ray ID,” an [identifier Cloudflare assigns to a request](https://developers.cloudflare.com/fundamentals/reference/cloudflare-ray-id/). **This page made up its own ID.** The page’s JavaScript filled in that number with `Math.random()`.

The script drew a check mark and sent my browser to `/api/click_report`. Every destination I saw in the resulting redirects was already in the page before I clicked.

Burp also explained why I’d seen Google on my computer. AMZRKT sent the desktop browser straight there. When Chrome identified itself as an Android phone or iPhone, AMZRKT served the checkbox page.

![AMZRKT sent the Windows desktop browser straight to Google. In mobile view, clicking the checkbox led to QSGPXY, KKLR or PUEEBC.](assets/redirect-map.png)

<p align="center"><em>Figure 3. The dashed arrows show where the checkbox led on different visits.</em></p>

### A missing letter tied two sites together

I compared the files my browser downloaded from `qsgpxy[.]top` and `pueebc[.]top`. **29 files matched byte for byte.** Both sites returned instructions to ask for a password.

In the shared JavaScript, the instruction for an email verification code was spelled `inputEmalCode`. The “i” in “Email” was missing. PUEEBC sent that same misspelling twice to tell the page which step to show next. I saw no evidence that a code was delivered or entered.

An earlier copy of the AMZRKT page in my archive listed another destination, `ortcrp[.]com`. I never reached it in Burp, but a [December 19 public scan](https://urlscan.io/result/01a28ba1-e2d2-74df-802d-f6c91bc1231d/) had captured the same script there. All 11 distinct files recorded from that domain matched both `.top` sites. None matched KKLR.

### Where did the account error come from?

On KKLR, I entered a fictitious email address. The page told me it couldn’t find my Amazon account. Was the browser generating that message?

KKLR returned the exact wording in its HTTP response. Later, the same error arrived over a WebSocket, an open connection between the page and server. I couldn’t verify whether KKLR ever checked the address with Amazon.

On a second connection, I caught the browser and server playing **ping-pong**. My browser sent `ping` and KKLR replied `pong`. That’s a routine way to check that the connection is still alive. The exchange alone can’t tell us whether a person was watching.

![Burp WebSocket message 7 shows the browser sending ping at 12:14:20. Message 8 shows KKLR replying pong at 12:14:26.](assets/websocket-ping-pong.png)

<p align="center"><em>Figure 4. Burp logged the browser’s ping and KKLR’s pong six seconds apart on the same WebSocket connection.</em></p>

### Who else got the same order number?

On December 17, two people reported voicemails to the Better Business Bureau ([first report](https://www.bbb.org/scamtracker/lookupscam/1503128), [second report](https://www.bbb.org/scamtracker/lookupscam/1503218)). Both messages included the same 17 digits I heard on Christmas morning and directed recipients to `amzkhp[.]com`. The next day, [MalwareTips published a text message example](https://malwaretips.com/blogs/amzkhp-com-amazon-recall-text-scam/) with that same number and website.

A [phone-generated transcript published December 21](https://malwaretips.com/blogs/amazon-recall-phone-call-scam-voicemail-order-number/) paired the same order number with `amzkpk[.]com`. [Gridinsoft recorded that domain on December 1](https://gridinsoft.com/online-virus-scanner/url/amzkpk-com) at the same IP address I saw for AMZRKT.

I concluded that the caller was trying to steer people into a **credential phishing** scheme. A product safety warning led to imitation sign-in pages that asked for account details. The shared IP and reused code didn’t establish who ran the sites or identify a specific phishing kit.

## Indicators of Compromise (IOCs)

I’ve defanged the addresses below. This table covers only what I observed in my December 25–26 Burp capture.

| Indicator | Where I observed it |
|---|---|
| `amzrkt[.]com` | Voicemail |
| `qsgpxy[.]top` | First destination I recorded after clicking the checkbox on December 25 |
| `kklr[.]eu[.]cc` | Imitation sign-in page and WebSocket traffic |
| `pueebc[.]top` | December 26 redirects and 29 files shared with QSGPXY |
| `43.172.38[.]49` | IP recorded for AMZRKT. |
| JavaScript SHA-256 | `index-BLdpZAhG.js` on `qsgpxy[.]top` and `pueebc[.]top` — `4ec125ff880d0af7b3d048a158b71a959d64eadd56a5563150906d6e02dd61fd` |

## How to Protect Yourself

- **Check the recall directly.** Open the Amazon app yourself. Check **Your Orders** or **Your Recalls and Product Safety Alerts** for affected purchases. [Amazon explains how to verify a recall](https://trustworthyshopping.aboutamazon.com/amazon-scam-trends).
- **Verify a suspicious call.** Contact Amazon through the app or send a screenshot of the call to `verify@amazon.com`.
- **Report the scam.** Amazon customers can use [Amazon’s Report a Scam page](https://www.amazon.com/gp/help/customer/display.html?nodeId=GRGRY7AQ3LMPXVCV). If you’re not an Amazon customer, email [reportascam@amazon.com](mailto:reportascam@amazon.com).
- **If you entered a password**, change it through Amazon and anywhere else you reused it. Turn on two-step verification and review your recent orders and account changes. The [FTC’s recovery guide](https://consumer.ftc.gov/articles/what-do-if-you-were-scammed) covers what to do if you shared other information or sent money.

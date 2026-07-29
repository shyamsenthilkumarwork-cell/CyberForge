# Trust Scan

scan this zip file and these features in it
1.When a scanned URL uses a shortener or redirect, resolve the full redirect chain server-side (via edge function) before scoring — don't score the shortener URL alone. Show the final destination domain in the verdict card, and flag if the chain has more than 2 hops or ends on a domain different from what the display text implied.

2.On the verdict card, add an expandable "How this score was calculated" section listing each check, its pass/fail state, and the exact points it added (e.g. "HTTPS missing: +15", "Domain age <30 days: +25"). Replace the flat 0-100 number alone with this itemized breakdown so the score is traceable, not a black box.

3.For UPI QR codes, validate the VPA suffix against known bank/PSP handles (e.g. @okaxis, @ybl, @paytm, @upi). Flag unlisted or unusual suffixes as medium risk, and separately flag if the note field contains common scam phrasing ("refund", "cashback", "KYC") combined with a payment request rather than a payment receipt.

4.For domain homograph detection, convert the domain to punycode and check for mixed-script characters (e.g. Cyrillic mixed with Latin) instead of just comparing visual similarity. Flag domains with non-ASCII characters unless they're a known legitimate IDN.

5.WDefine and display the exact score bands behind each verdict (e.g. 0-30 LOW, 31-70 MEDIUM, 71-100 HIGH). For MEDIUM/HIGH, replace the hard block with a "Proceed anyway" option requiring an explicit click past the warning, and log that override event instead of silently blocking or allowing.then a QR decodes as plain text (not a recognized URI/Wi-Fi/UPI format), still scan the text for embedded URLs and run the same URL threat checks on any found — don't skip analysis just because the payload type is "plain text.

6.

This project was built with [Lovable](https://lovable.dev).

**Live app**: https://trust-lens-scanner.lovable.app

## Build with Lovable

Continue developing this project in the [Lovable editor](https://lovable.dev/projects/688ebcd3-e3e1-4964-9b0f-acd038fa6d82).

- **Ship faster**: describe what you want to build and Lovable handles the code.
- **Stay in sync**: every change made in Lovable is committed straight to this repository.
- **Full ownership**: this code is yours. Push to `main` on GitHub and your changes sync back into Lovable, ready for your next prompt.

## Development

Prefer working locally? You need Node.js and npm — [install with nvm](https://github.com/nvm-sh/nvm#installing-and-updating).

```sh
git clone <this-repository-url>
cd <repository-name>
npm i
npm run dev
```

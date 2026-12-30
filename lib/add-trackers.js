'use strict';

const he = require('he');

const { rewriteTextNodes } = require('./rewrite-text-nodes');

const { getSignedFormDataSync, getServiceSecret, SIGNING_PURPOSE } = require('./tools');

async function addOpenTracker(html, account, messageId, baseUrl) {
    // add open tracker

    const serviceSecret = await getServiceSecret();

    const openTrackUrl = new URL('open.gif', baseUrl);

    let { data, signature } = getSignedFormDataSync(
        serviceSecret,
        {
            act: 'open',
            acc: account,
            msg: messageId
        },
        true,
        SIGNING_PURPOSE.TRACKING
    );

    openTrackUrl.searchParams.append('data', data);
    if (signature) {
        openTrackUrl.searchParams.append('sig', signature);
    }

    const openTracker = `<img src="${openTrackUrl.href}" style="border: 0px; width:1px; height: 1px;" tabindex="-1" width="1" height="1" alt="">`;
    const bodyEndTagMatch = html.match(/<\/body/i);

    if (!bodyEndTagMatch) {
        // append to HTML content
        html += openTracker;
    } else {
        // paste in front of the body end tag
        html = html.substr(0, bodyEndTagMatch.index) + openTracker + html.substr(bodyEndTagMatch.index);
    }

    return html;
}

// Every rewritten link carries the base URL and a signed blob, so a message of many short links grows
// many times over. Past this many added characters the remaining links are left as they are
const MAX_CLICK_TRACKING_GROWTH = 5 * 1024 * 1024;

async function addClickTrackers(html, account, messageId, baseUrl, budget) {
    // add click trackers

    const serviceSecret = await getServiceSecret();

    // `[^<>]*` rather than `[^>]*` for the attributes before href: an anchor that is never closed
    // used to let the scan run to the end of the document from every `<a` and backtrack over it
    // looking for ` href`, quadratic in the number of anchors (80 KB of `<a ` took most of a
    // second). Stopping at the next `<` costs nothing for well-formed markup, where a tag never
    // contains one
    html = html.replace(/(<a[^<>]* href\s*=[\s"']*)(http[^"'>\s]+)/gi, (match, prefix, url) => {
        if (budget.left <= 0) {
            return match;
        }

        const redirectUrl = new URL('redirect', baseUrl);

        try {
            url = he.decode(url);
        } catch (err) {
            // ???
        }

        // check if we need to rewrite the URL
        try {
            let parsedUrl = new URL(url);
            if (parsedUrl.origin === redirectUrl.origin) {
                switch (parsedUrl.pathname) {
                    case '/unsubscribe':
                    case '/redirect':
                        // do not rewrite the URL
                        return match;
                }
            }
        } catch (err) {
            // ???
        }

        let { data, signature } = getSignedFormDataSync(
            serviceSecret,
            {
                act: 'click',
                url,
                acc: account,
                msg: messageId
            },
            true,
            SIGNING_PURPOSE.TRACKING
        );

        redirectUrl.searchParams.append('data', data);
        if (signature) {
            redirectUrl.searchParams.append('sig', signature);
        }

        const rewritten =
            prefix +
            he.encode(redirectUrl.href, {
                useNamedReferences: true
            });
        budget.left -= rewritten.length - match.length;
        return rewritten;
    });

    return html;
}

async function addTrackers(raw, account, messageId, baseUrl, opts) {
    let { trackClicks, trackOpens } = opts || {};
    let openTrackerAdded = false;
    // one budget for the whole message, which can have several HTML parts
    const budget = { left: MAX_CLICK_TRACKING_GROWTH };
    return await rewriteTextNodes(raw, {
        async htmlRewriter(html) {
            if (trackOpens && !openTrackerAdded) {
                html = await addOpenTracker(html, account, messageId, baseUrl);
                openTrackerAdded = true;
            }

            if (trackClicks) {
                html = await addClickTrackers(html, account, messageId, baseUrl, budget);
            }
            return html;
        }
    });
}

module.exports = { addTrackers };

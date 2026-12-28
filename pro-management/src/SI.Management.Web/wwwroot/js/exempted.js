// #264: a view's "Show exempted" / "Include exempted" tick is carried through every link and GET form inside the page's
// main content, so a drill-down shows the same population. The server builds the main links with the tick already
// (ExemptedTick.Carry); this covers every other in-page link. Links that leave the app, set the tick themselves or are
// the tick are left alone. Nothing is stored: the tick lives in the URL of this view only.
(function () {
    'use strict';
    var bar = document.querySelector('[data-exempted-bar]');
    if (!bar) return;
    var value = bar.getAttribute('data-exempted-carry');
    if (value !== '1' && value !== '0') return;
    var main = document.getElementById('main');
    if (!main) return;
    var key = 'exempted';
    // Only a same-site link ("/path", never "//host" or "/\host") is changed; null = leave it. The link is resolved against
    // this page's own origin and refused unless it stays there. What is written back is its path + query + fragment, so a path
    // that would be read as another host on its own (the resolver turns "/.//host" into "//host") is left alone too.
    function carry(href) {
        if (!href || href.charAt(0) !== '/' || href.charAt(1) === '/' || href.charAt(1) === '\\') return null;
        var url;
        try { url = new URL(href, window.location.origin); } catch (e) { return null; }
        if (url.origin !== window.location.origin || url.pathname.indexOf('//') === 0) return null;
        if (url.searchParams.has(key)) return null;
        url.searchParams.set(key, value);
        return url.pathname + url.search + url.hash;
    }
    main.querySelectorAll('a[href]').forEach(function (a) {
        if (a.hasAttribute('data-exempted-tick')) return;
        var c = carry(a.getAttribute('href'));
        if (c !== null) a.setAttribute('href', c);
    });
    main.querySelectorAll('form').forEach(function (f) {
        if ((f.getAttribute('method') || 'get').toLowerCase() !== 'get') return;
        if (f.querySelector('input[name="' + key + '"]')) return;
        var input = document.createElement('input');
        input.type = 'hidden'; input.name = key; input.value = value;
        f.appendChild(input);
    });
})();

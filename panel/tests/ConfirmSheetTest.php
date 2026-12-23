<?php
declare(strict_types=1);

test('confirmation sheet: typed confirmations keep a box for no-JavaScript use, and nothing uses the browser\'s own confirm()', function () {
    $typed = 0;
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(MH_ROOT . '/views', FilesystemIterator::SKIP_DOTS));
    foreach ($files as $file) {
        $src = (string) file_get_contents((string) $file);
        if (preg_match_all('/data-confirm-type="(.*?)<\/form>/s', $src, $m)) {
            foreach ($m[1] as $body) {
                $typed++;
                assert_true((bool) preg_match('/<input name="confirm"[^\n]*data-confirm-inline/', $body), basename((string) $file) . ': a typed confirmation needs its own confirm box');
            }
        }
        assert_true(!preg_match('/onsubmit=|\bconfirm\(/', $src), basename((string) $file) . ' asks with the browser\'s confirm()');
    }
    assert_true($typed >= 3, 'site, database and cluster deletion ask for the name');
    $js = (string) file_get_contents(MH_ROOT . '/public/assets/app.js');
    assert_same(1, preg_match_all('/window\.confirm\(/', $js), 'only the fallback for browsers without <dialog>');
    assert_true(!preg_match('/[^.\w]confirm\(/', $js), 'app.js calls mhConfirm, not confirm()');
});

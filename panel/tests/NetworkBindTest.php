<?php
declare(strict_types=1);

use ManageHost\Provisioning\NetworkBind;

test('network storage: the mount check accepts the site\'s own folder on NFS and on local disks, and nothing else', function () {
    // Real lines from a Krystal File Storage (NFS 4.2) server: NFS shows root "/" and puts the folder in the source.
    $e = NetworkBind::parseMountinfo([
        '29 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw',
        '353 29 0:58 / /mnt/managehost-files rw,noatime shared:590 - nfs4 nfs1.lon.storage.cloud.krystal.io:/export/cloud_fsv_931ourb9avODOZzV rw,vers=4.2,hard',
        '362 29 0:58 / /home/sites/mh_site3/network rw,noatime shared:590 - nfs4 nfs1.lon.storage.cloud.krystal.io:/export/cloud_fsv_931ourb9avODOZzV/mh_site3 rw,vers=4.2,hard',
        '363 29 0:58 / /home/sites/mh_site4/network rw,noatime shared:590 - nfs4 nfs1.lon.storage.cloud.krystal.io:/export/cloud_fsv_931ourb9avODOZzV/mh_site3 rw,vers=4.2,hard',
        '40 29 252:1 /srv/share/mh_site5 /home/sites/mh_site5/network rw - ext4 /dev/vda1 rw',
        '41 29 252:1 /srv/share/other /home/sites/mh_site6/network rw - ext4 /dev/vda1 rw',
        '42 29 0:12 /x\040y /mnt/a\040b rw - tmpfs tmpfs rw',
    ]);
    assert_same(['nfs4', '/mnt/a b'], [$e[1]['fstype'], $e[6]['point']]);
    assert_true(NetworkBind::matches($e, '/home/sites/mh_site3/network', '/mnt/managehost-files/mh_site3'), 'NFS: its own folder');
    assert_true(!NetworkBind::matches($e, '/home/sites/mh_site4/network', '/mnt/managehost-files/mh_site4'), 'NFS: another site\'s folder is refused');
    assert_true(NetworkBind::matches($e, '/home/sites/mh_site5/network', '/srv/share/mh_site5'), 'local disk: its own folder');
    assert_true(!NetworkBind::matches($e, '/home/sites/mh_site6/network', '/srv/share/mh_site6'), 'local disk: another folder is refused');
    assert_true(!NetworkBind::matches($e, '/home/sites/mh_site7/network', '/mnt/managehost-files/mh_site7'), 'nothing mounted');
});

import hashlib
import os
import struct
import subprocess

from harness.api import check
from harness.env import SRCDIR
from harness.efivars import LOADER, utf16z
from harness.media import HostFile, Tree, fat_names, file_bytes
from harness.ports import Drive, UEFI_PORTS
from harness.report import Report, unescape
from cases._common import entry, kernel_file, wait_panic
from cases.linux import NON_X86, bzimage, stub, stub_report, x86_report
from cases.menu import LIMINE_VENDOR, booted_cmdline
from cases.multiboot import mb1_kernel, mb1_report, mb2_kernel, mb2_report
from cases.tsc import SIM, build_cc
from cases.uefi import probe_file, stored, uefi_boot, var_data, var_text

# Boot counting: systemd's Automatic Boot Assessment (systemd.io's document,
# which carries no version), with the counters in file names as the UAPI.1
# Boot Loader Specification's "Boot counting" has them, and what
# systemd-bless-boot (systemd 258) takes from LoaderBootCountPath. CONFIG.md
# says which files Limine counts; [intent] marks what only its code says.

# name, the name without counters, and the counters read and the name of the
# next attempt, or None where the name carries no counters.
NAMES = (
    ('arch+3.efi', 'arch.efi', '3 0 arch+2-1.efi'),
    ('arch+3-0.efi', 'arch.efi', '3 0 arch+2-1.efi'),
    ('arch+1-2.efi', 'arch.efi', '1 2 arch+0-3.efi'),
    ('arch+0-3.efi', 'arch.efi', '0 3 arch+0-4.efi'),
    ('arch+10.efi', 'arch.efi', '10 0 arch+09-1.efi'),
    ('arch+010-08.efi', 'arch.efi', '10 8 arch+009-09.efi'),
    ('arch+1-99.efi', 'arch.efi', '1 99 arch+0-99.efi'),
    ('arch+0-9.efi', 'arch.efi', '0 9 arch+0-9.efi'),
    ('vmlinuz+2', 'vmlinuz', '2 0 vmlinuz+1-1'),
    ('linux-6.12.4+3-0.efi', 'linux-6.12.4.efi', '3 0 linux-6.12.4+2-1.efi'),
    ('a+b+3.conf', 'a+b.conf', '3 0 a+b+2-1.conf'),
    ('arch+999999999-999999999.efi', 'arch.efi', '999999999 999999999 arch+999999998-999999999.efi'),
    ('arch+1234567890.efi', 'arch.efi', None),
    ('arch.efi', 'arch.efi', None),
    ('arch+.efi', 'arch.efi', None),
    ('arch+3-.efi', 'arch.efi', None),
    ('arch+3-1-1.efi', 'arch.efi', None),
    ('arch+x.efi', 'arch.efi', None),
    ('arch-3.efi', 'arch.efi', None),
    ('arch+3.EFI', 'arch.efi', None),
    ('Arch+3.efi', 'arch.efi', None),
    ('arch+3.efi.bak', 'arch.efi', None),
    ('arch2+3.efi', 'arch.efi', None),
    ('x' * 60 + '+3.efi', 'x' * 60 + '.efi', '3 0 '),
)


@check(ports=['bios'], tags=['bootcount'])
def bootcount_names(t):
    """[spec] A name carries counters as +LEFT or +LEFT-DONE before its
    extension. An attempt takes one from the tries left, down to 0, and adds
    one to the tries done, each keeping its width, the tries done capped at
    the most that fits. [intent] Counters of more than 9 digits are not read,
    and a next name too long for its buffer is refused."""
    exe = t.path('bootcount')
    res = subprocess.run(build_cc(t) + ['-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                                        '-I', os.path.join(SIM, 'stubs'), '-I', os.path.join(SRCDIR, 'common'),
                                        os.path.join(SIM, 'bootcount.c'),
                                        os.path.join(SRCDIR, 'common', 'lib', 'bootcount.c'), '-o', exe],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    t.require(res.returncode == 0, 'building the simulation failed:\n' + res.stdout.decode(errors='replace'))
    args = [arg for name, plain, _ in NAMES for arg in (name, plain)]
    r = Report(subprocess.run([exe] + args, stdout=subprocess.PIPE, timeout=60).stdout.decode(), 'B BOOTCOUNT-SIM')
    t.require(r.done is not None, 'the simulation did not finish')
    for i, (name, plain, expect) in enumerate(NAMES):
        t.expect_eq(r[str(i)], 'none' if expect is None else expect, f'{name!r} for {plain!r}')


def probe(title, path, commands=f'info var:LoaderBootCountPath@{LOADER} var:LoaderFeatures@{LOADER}'):
    return entry(title, 'efi', path, commands)


def boot_count_path(report):
    return var_text(report, 'LoaderBootCountPath')


@check(ports=UEFI_PORTS, tags=['bootcount'])
def bootcount_efi_image(t):
    """An entry naming probe.efi boots probe+3-0.efi where there is no
    probe.efi: the file is renamed for the attempt first, the image is loaded
    under its new name, and LoaderBootCountPath gives that name to the OS for
    this boot alone."""
    config = 'timeout: 0\n' + probe('Probe', 'boot():/EFI/Linux/probe.efi')
    m, disk = uefi_boot(t, config, files={'/EFI/Linux/probe+3-0.efi': HostFile(probe_file(t))})
    r = t.kernel_report(m, begin='B EFIPROBE')
    t.expect_eq(boot_count_path(r), '\\EFI\\Linux\\probe+2-1.efi',
                '[spec] LoaderBootCountPath: the renamed file, rooted, as systemd-bless-boot wants it')
    t.check(r['var.LoaderBootCountPath'].startswith('attrs 6 '),
            f'[intent] LoaderBootCountPath is volatile: {r["var.LoaderBootCountPath"]}')
    t.expect_eq(unescape(r['file_path']), '\\EFI\\Linux\\probe+2-1.efi',
                'the image\'s file path names the renamed file')
    features = var_data(r, 'LoaderFeatures')
    t.check(features is not None and struct.unpack('<Q', features)[0] & 1 << 4,
            '[spec] LoaderFeatures announces boot counting')
    left = stored(m)
    t.expect_eq(fat_names(disk, '/EFI/Linux'), ['probe+2-1.efi'], '[spec] the file renamed on disk')
    t.check(('LoaderBootCountPath', LOADER) not in left, '[intent] LoaderBootCountPath not kept across boots')


@check(ports=UEFI_PORTS, tags=['bootcount'])
def bootcount_attempts(t):
    """Each boot of a Limine protocol executable named with counters is one
    attempt, down to no tries left, after which it still boots; the path
    keeps its hash, which the contents still match."""
    kernel = file_bytes(HostFile(kernel_file(t, 'full')))
    digest = hashlib.blake2b(kernel).hexdigest()
    config = 'timeout: 0\n' + entry('Counted', 'limine', f'boot():/boot/sub dir/kernel.elf#{digest}', 'counted')
    tree = Tree()
    tree.add('/boot/sub dir/kernel+2.elf', kernel)
    t.limine_files(config, tree)
    disk = t.boot_disk(tree)
    for name in ('kernel+1-1.elf', 'kernel+0-2.elf', 'kernel+0-3.elf'):
        m = t.boot(disk)
        r = t.kernel_report(m)
        t.expect_eq(unescape(r['cmdline']), 'counted', f'booted for {name}')
        t.expect_eq(unescape(r['executable_file.path']), f'/boot/sub dir/{name}',
                    '[intent] the executable file\'s path is the renamed one')
        m.stop()
        t.expect_eq(fat_names(disk, '/boot/sub dir'), [name], '[spec] the file renamed on disk')


@check(ports=UEFI_PORTS, tags=['bootcount'])
def bootcount_other_protocols(t):
    """The kernels of the linux and multiboot protocols are counted likewise,
    here under a name with no extension."""
    if t.port.name in NON_X86:
        cases = [('linux', stub(t), stub_report)]
    else:
        cases = [('linux', bzimage(t), x86_report), ('multiboot1', HostFile(mb1_kernel(t)), mb1_report),
                 ('multiboot2', HostFile(mb2_kernel(t)), mb2_report)]
    for protocol, kernel, report in cases:
        config = 'timeout: 0\n' + entry('Counted', protocol, 'boot():/kernels/kernel', 'console=ttyS0')
        tree = Tree()
        tree.add('/kernels/kernel+1', kernel)
        t.limine_files(config, tree)
        disk = t.boot_disk(tree)
        m = t.boot(disk)
        t.check(report(t, m).done is not None, f'{protocol}: the kernel booted')
        m.stop()
        t.expect_eq(fat_names(disk, '/kernels'), ['kernel+0-1'], f'{protocol}: the kernel renamed on disk')


@check(ports=UEFI_PORTS, tags=['bootcount'])
def bootcount_not_counted(t):
    """A file found under the name the entry gives is booted as it is, a file
    with counters beside it left alone, and no LoaderBootCountPath is set."""
    config = 'timeout: 0\n' + probe('Probe', 'boot():/probe.efi')
    m, disk = uefi_boot(t, config, files={'/probe+3-0.efi': HostFile(probe_file(t))})
    r = t.kernel_report(m, begin='B EFIPROBE')
    t.expect_eq(boot_count_path(r), None, '[spec] no LoaderBootCountPath for a file without counters')
    t.expect_eq(unescape(r['file_path']), '\\probe.efi', 'probe.efi booted')
    m.stop()
    names = fat_names(disk)
    t.check('probe+3-0.efi' in names and 'probe.efi' in names, f'nothing renamed: {names}')


@check(ports=UEFI_PORTS, tags=['bootcount'])
def bootcount_read_only(t):
    """[intent] Where the file cannot be renamed, as on a disk that cannot be
    written, it is booted under the name it has, and no LoaderBootCountPath
    is set, there being no attempt on record for the OS to confirm."""
    config = 'timeout: 0\n' + probe('Probe', 'boot():/probe.efi')
    tree = Tree()
    tree.add('/probe+3-0.efi', HostFile(probe_file(t)))
    t.limine_files(config, tree)
    disk = t.boot_disk(tree)
    m = t.boot(drives=[Drive(disk.path, kind='virtio', readonly=True, bootindex=1)])
    r = t.kernel_report(m, begin='B EFIPROBE')
    t.expect_eq(boot_count_path(r), None, 'no LoaderBootCountPath')
    t.expect_eq(unescape(r['file_path']), '\\probe+3-0.efi', 'probe+3-0.efi booted')
    m.stop()
    t.expect_eq(fat_names(disk), ['EFI', 'boot', 'probe+3-0.efi'], 'nothing renamed')


@check(ports=['bios'], tags=['bootcount'])
def bootcount_bios(t):
    """CONFIG.md: boot counting is UEFI only, so on BIOS a file with counters
    does not stand in for the one an entry names."""
    config = 'timeout: 0\n' + entry('Counted', 'limine', 'boot():/boot/kernel.elf', 'counted')
    tree = Tree()
    tree.add('/boot/kernel+3-0.elf', HostFile(kernel_file(t, 'full')))
    t.limine_files(config, tree)
    disk = t.boot_disk(tree)
    m = t.boot(disk)
    message, _ = wait_panic(t, m)
    t.check('Failed to open executable' in message, f'the executable is not found: {message}')
    m.stop()
    t.check('kernel+3-0.elf' in fat_names(disk, '/boot'), 'nothing renamed')


def counted_kernels(t, **names):
    """The Limine protocol executable under each of the names, in /boot."""
    return {f'/boot/{name}': HostFile(kernel_file(t, 'full')) for name in names.values()}


def kernel_entry(title, level=1):
    return f'{"/" * level}{title}\n    protocol: limine\n    path: boot():/boot/{title.lower()}.elf\n' \
           f'    cmdline: {title.lower()}\n'


SELECTED = probe('Good', 'boot():/probe.efi', f'var:LoaderEntrySelected@{LOADER}')


@check(ports=UEFI_PORTS, tags=['bootcount', 'menu'])
def bootcount_bad_entry_passed_over(t):
    """[spec] With no entry asked for, a first entry whose file has no tries
    left is passed over for the first entry that is not so, wherever in the
    menu, and LoaderEntrySelected names the entry booted. One with tries left
    is booted as any other, and if all have none, so is the first."""
    files = counted_kernels(t, a='a+0-3.elf')
    for config, selected in (('timeout: 0\n' + kernel_entry('A') + SELECTED, 'Good'),
                             ('timeout: 0\n' + kernel_entry('A') + '/Dir\n' + SELECTED.replace('/', '//'),
                              'Dir.Good')):
        m, disk = uefi_boot(t, config, files=files)
        r = t.kernel_report(m, begin='B EFIPROBE')
        t.expect_eq(var_text(r, 'LoaderEntrySelected'), selected, f'the entry booted, of {config!r}')
        m.stop()
        t.check('a+0-3.elf' in fat_names(disk, '/boot'), 'the file passed over is not renamed')

    for files, expect, renamed in ((counted_kernels(t, a='a+2-1.elf'), 'a', 'a+1-2.elf'),
                                   (counted_kernels(t, a='a+0-3.elf', b='b+0-1.elf'), 'a', 'a+0-4.elf')):
        m, disk = uefi_boot(t, 'timeout: 0\n' + kernel_entry('A') + kernel_entry('B'), files=files)
        t.expect_eq(booted_cmdline(t, m), expect, f'the entry booted with {sorted(files)}')
        m.stop()
        t.check(renamed in fat_names(disk, '/boot'), f'{renamed} is the attempt counted')


@check(ports=UEFI_PORTS, tags=['bootcount', 'menu'])
def bootcount_bad_entry_not_remembered(t):
    """[intent] remember_last_entry does not restore an entry whose file has
    no tries left, which each boot would otherwise remember anew, so
    default_entry applies; it restores any other."""
    config = ('timeout: 0\nremember_last_entry: yes\ndefault_entry: 3\n' + kernel_entry('A') + kernel_entry('B')
              + kernel_entry('C'))
    files = counted_kernels(t, a='a+0-3.elf', b='b.elf', c='c.elf')
    for remembered, expect in (('A', 'c'), ('B', 'b')):
        last = ('LimineLastBootedEntry', LIMINE_VENDOR, remembered.encode() + b'\0')
        m, _ = uefi_boot(t, config, [last], files=files)
        t.expect_eq(booted_cmdline(t, m), expect, f'the entry booted with {remembered} remembered')
        m.stop()


def var(name, value):
    return (name, LOADER, utf16z(value))


@check(ports=UEFI_PORTS, tags=['bootcount', 'menu'])
def bootcount_preferred_entry(t):
    """[spec] A preferred entry, from preferred_entry or else from
    LoaderEntryPreferred, is selected ahead of the default one unless its
    file has no tries left; the default entry, from default_entry or else
    from LoaderEntryDefault, is selected even so, as is LoaderEntryOneShot's,
    ahead of both. [intent] preferred_entry set keeps LoaderEntryPreferred
    from being read, as default_entry does LoaderEntryDefault."""
    menu = kernel_entry('A') + kernel_entry('B') + kernel_entry('C')
    files = counted_kernels(t, a='a+0-3.elf', b='b.elf', c='c.elf')
    preferred, default, oneshot = 'LoaderEntryPreferred', 'LoaderEntryDefault', 'LoaderEntryOneShot'
    for globals_, variables, expect in (
            ('preferred_entry: 3\n', [], 'c'),
            ('preferred_entry: C\n', [], 'c'),
            ('preferred_entry: 3\ndefault_entry: 2\n', [], 'c'),
            ('preferred_entry: 1\n', [], 'b'),
            ('preferred_entry: 1\ndefault_entry: 3\n', [], 'c'),
            ('preferred_entry: 9\n', [], 'b'),
            ('', [var(preferred, 'C')], 'c'),
            ('default_entry: 2\n', [var(preferred, 'C')], 'c'),
            ('', [var(preferred, 'C'), var(default, 'B')], 'c'),
            ('', [var(preferred, 'A')], 'b'),
            ('', [var(preferred, 'A'), var(default, 'C')], 'c'),
            ('', [var(preferred, 'Nope'), var(default, 'C')], 'c'),
            ('preferred_entry: 2\n', [var(preferred, 'C')], 'b'),
            ('preferred_entry: 1\n', [var(preferred, 'C')], 'b'),
            ('default_entry: 1\n', [], 'a'),
            ('', [var(default, 'A')], 'a'),
            ('preferred_entry: 3\n', [var(oneshot, 'A')], 'a')):
        m, disk = uefi_boot(t, 'timeout: 0\n' + globals_ + menu, variables, files=files)
        what = f'{globals_!r} and {[(name, data.decode("utf-16-le")) for name, _, data in variables]}'
        t.expect_eq(booted_cmdline(t, m), expect, f'the entry booted with {what}')
        left = stored(m)
        if any(name == preferred for name, _, _ in variables):
            t.check((preferred, LOADER) in left, f'[spec] {preferred} kept')
        t.check(('a+0-4.elf' if expect == 'a' else 'a+0-3.elf') in fat_names(disk, '/boot'),
                f'only the file booted is counted, with {what}')


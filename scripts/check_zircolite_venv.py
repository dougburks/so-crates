"""Check that Zircolite's venv loads every native library it holds.

The Dockerfile runs this twice: in the zircolite-builder stage, after the
venv's native libraries are stripped (a broken strip fails the build), and in
the final image, after the venv is copied in (a runtime library the slim
image lacks fails it too - the builder has every -dev package, so its check
alone can't catch that).

Importing a module only proves so much: several packages fall back to pure
Python when their C module fails to load (ijson, markupsafe, PyYAML), and
pycryptodome loads its libraries through ctypes, which `import` can't. So
every extension module is imported, then the fallbacks are checked by name
and pycryptodome is used.

Run it with the venv's own Python: /usr/local/lib/zircolite-venv/bin/python3
"""

import importlib
import pathlib
import sys
import sysconfig

# Loaded with ctypes by the package itself, never imported as a module
_CTYPES_PACKAGES = ('Cryptodome',)


def _extension_modules(site):
    for so in sorted(site.rglob('*.so')):
        rel = so.relative_to(site)
        # auditwheel's vendored libraries (<package>.libs/) are loaded by
        # the extension modules that link them, not imported
        if rel.parts[0].endswith('.libs') or rel.parts[0] in _CTYPES_PACKAGES:
            continue
        yield '.'.join(rel.parts[:-1] + (rel.name.split('.')[0],))


def main():
    site = pathlib.Path(sysconfig.get_paths()['purelib'])
    failed = []
    modules = list(_extension_modules(site))
    for name in modules:
        try:
            importlib.import_module(name)
        except Exception as e:  # noqa: BLE001 - report every failure
            failed.append(f'{name}: {e!r}')

    def check(label, test):
        try:
            if not test():
                failed.append(f'{label}: fell back to pure Python')
        except Exception as e:  # noqa: BLE001
            failed.append(f'{label}: {e!r}')

    def cryptodome():
        from Cryptodome.Cipher import AES
        from Cryptodome.Hash import SHA256
        from Cryptodome.PublicKey import ECC
        AES.new(b'k' * 16, AES.MODE_GCM).encrypt(b'x')
        ECC.generate(curve='ed25519')
        return SHA256.new(b'').hexdigest().startswith('e3b0c442')

    def flatten_kernel():
        from zircolite.streaming import select_flatten_kernel
        select_flatten_kernel('cython')
        return True

    check('ijson', lambda: importlib.import_module('ijson').backend == 'yajl2_c')
    check('markupsafe', lambda: importlib.import_module('markupsafe')._escape_inner.__module__ == 'markupsafe._speedups')
    check('yaml', lambda: importlib.import_module('yaml').__with_libyaml__)
    check('pycryptodome', cryptodome)
    check('zircolite flatten kernel', flatten_kernel)

    if len(modules) < 20:
        failed.append(f'only {len(modules)} extension modules found in {site} - wrong Python?')
    if failed:
        print('Zircolite venv check failed:', *failed, sep='\n  ', file=sys.stderr)
        return 1
    print(f'Zircolite venv: {len(modules)} extension modules load, C backends in use')
    return 0


if __name__ == '__main__':
    sys.exit(main())

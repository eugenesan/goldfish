# goldfish-nexus: compile the project-root C components (NFC + SeedKeeper)
# into the host simulator and host test builds.  The board env is untouched.
#
# Sources live in ../../../components (project root), not in firmware/src, so
# they are added with BuildSources and kept out of the source tree.  The
# simulator links the virtual card backend by default; GOLDFISH_NEXUS_PCSC=1
# in the environment (or scripts/build-sim.sh --pcsc) also links the PC/SC
# host backend and selects it at run time with GOLDFISH_NFC_PCSC=1.
import os

from SCons.Script import Import

Import("env")  # noqa: F821

env_name = env.subst("$PIOENV")  # noqa: F821
if env_name not in ("sim", "test"):
    Return()  # noqa: F821

project_dir = env.subst("$PROJECT_DIR")  # noqa: F821
root = os.path.abspath(os.path.join(project_dir, "..", ".."))  # goldfish/firmware -> project root
components = os.path.join(root, "components")
build_dir = env.subst("$BUILD_DIR")

wally_dir = os.environ.get("GOLDFISH_NEXUS_LIBWALLY_DIR")
if not wally_dir:
    wally_dir = os.path.join(env.subst("$PROJECT_LIBDEPS_DIR"), env_name, "libwally-core")  # noqa: F821
mbedtls_root = os.environ.get("GOLDFISH_NEXUS_MBEDTLS_HOST")
if not mbedtls_root:
    mbedtls_root = os.path.join(os.path.dirname(build_dir), "..", "deps", "mbedtls-host")

env.Append(CPPPATH=[  # noqa: F821
    os.path.join(project_dir, "lib", "wally", "config"),
    os.path.join(components, "seedkeeper"),
    os.path.join(components, "nfc"),
    os.path.join(components, "goldfish"),
    os.path.join(mbedtls_root, "include"),
    os.path.join(wally_dir, "include"),
    wally_dir,
    os.path.join(wally_dir, "src"),
    os.path.join(wally_dir, "src", "ccan"),
    os.path.join(wally_dir, "src", "secp256k1", "include"),
])

env.Append(CPPDEFINES=[  # noqa: F821
    "SEEDKEEPER_SECURE_CHANNEL=1",
    "KERN_NFC_BACKEND_MOCK=1",
    "GOLDFISH_USE_PSA=1",
])

use_pcsc = os.environ.get("GOLDFISH_NEXUS_PCSC", "0") == "1"
if use_pcsc:
    env.Append(CPPDEFINES=["KERN_NFC_BACKEND_PCSC=1"])  # noqa: F821
    env.Append(LIBS=["pcsclite"])  # noqa: F821
    if os.path.isdir("/usr/include/PCSC"):
        env.Append(CPPPATH=["/usr/include/PCSC"])  # noqa: F821
    pcsc_src = [os.path.join(components, "nfc", "nfc_pcsc.c")]
else:
    pcsc_src = []

srcs = [
    os.path.join(components, "seedkeeper", "seedkeeper.c"),
    os.path.join(components, "seedkeeper", "seedkeeper_ecdh.c"),
    os.path.join(components, "nfc", "nfc.c"),
    os.path.join(components, "nfc", "nfc_mock.c"),
] + pcsc_src

# Compile each file individually into a static library under the target's
# build dir (never into the source tree); the test runner and simulator both
# link it through LIBS.
variant = os.path.join(build_dir, "nexus_components")
objs = []
for src in srcs:
    out = env.Object(  # noqa: F821
        target=os.path.join(variant, os.path.splitext(os.path.basename(src))[0]),
        source=src,
    )
    objs.append(out)
lib = env.StaticLibrary(os.path.join(variant, "nexus_stack"), objs)  # noqa: F821

# Host mbedTLS 3.6.7 (pinned by scripts/build-deps.sh): SeedKeeper's
# secure channel and the unified-sighash PSA-style streaming hash.
if not isinstance(lib, (list, tuple)):
    lib = [lib]
env.Append(  # noqa: F821
    LIBPATH=[os.path.join(mbedtls_root, "lib")],
    LIBS=lib + ["mbedcrypto"],
)

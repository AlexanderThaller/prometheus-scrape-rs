"""PGO training as a Bazel action.

`pgo_profile` runs an instrumented binary through its deterministic
`--pgo-training` workload and merges the raw profiles into one .profdata.

rules_rust has no notion of PGO, and the profile has to reach every rustc
invocation in the graph (dependencies included, as RUSTFLAGS does for Cargo),
which no attribute can express. So this rule only produces the profile; the
optimized build is a second invocation that passes it as
`--@rules_rust//rust/settings:extra_rustc_flag=-Cprofile-use=<path>`. See
image/bazel.sh.
"""

def _pgo_profile_impl(ctx):
    binary = ctx.executable.binary
    corpus_dirs = {f.dirname: None for f in ctx.files.corpus}
    if len(corpus_dirs) > 1:
        fail("corpus files must share one directory, got: %s" % corpus_dirs.keys())

    # The instrumented binary was built with a bare -Cprofile-generate, so it
    # writes wherever LLVM_PROFILE_FILE says. %m keeps one file per binary
    # signature, %p one per process.
    raw = ctx.actions.declare_directory(ctx.label.name + ".profraw")
    args = ctx.actions.args()
    args.add("--pgo-training")
    if corpus_dirs:
        args.add("--pgo-corpus", corpus_dirs.keys()[0])
    ctx.actions.run(
        executable = binary,
        arguments = [args],
        inputs = ctx.files.corpus,
        outputs = [raw],
        env = {"LLVM_PROFILE_FILE": raw.path + "/%m_%p.profraw"},
        mnemonic = "PgoTraining",
        progress_message = "Running PGO training workload of %{label}",
    )

    # rustup's llvm-profdata links libLLVM dynamically from the rustc
    # component, which the resolved Rust toolchain already has on disk.
    rustc_lib = ctx.toolchains["@rules_rust//rust:toolchain_type"].rustc_lib
    libllvm = [f for f in rustc_lib.to_list() if f.basename.startswith("libLLVM.so")]
    if not libllvm:
        fail("no libLLVM.so in the Rust toolchain's rustc_lib")

    profdata = ctx.actions.declare_file(ctx.label.name + ".profdata")
    merge = ctx.actions.args()
    merge.add("merge")
    merge.add("--output", profdata)
    merge.add_all([raw], expand_directories = True)
    ctx.actions.run(
        executable = ctx.executable._llvm_profdata,
        arguments = [merge],
        inputs = depset([raw], transitive = [rustc_lib]),
        outputs = [profdata],
        env = {"LD_LIBRARY_PATH": libllvm[0].dirname},
        mnemonic = "PgoMerge",
        progress_message = "Merging PGO profiles of %{label}",
    )

    return [DefaultInfo(files = depset([profdata]))]

pgo_profile = rule(
    implementation = _pgo_profile_impl,
    doc = "Runs `binary --pgo-training` and merges the profile it writes.",
    attrs = {
        "binary": attr.label(
            doc = "Binary built with -Cprofile-generate (--config=pgo-generate). " +
                  "Target configuration on purpose: it is the image binary, " +
                  "and a static musl x86-64 executable runs on the exec host.",
            executable = True,
            cfg = "target",
            mandatory = True,
        ),
        "corpus": attr.label_list(
            doc = "Exposition bodies passed as --pgo-corpus.",
            allow_files = True,
        ),
        "_llvm_profdata": attr.label(
            # Not @llvm//tools:llvm-profdata: it has to be the same LLVM as
            # rustc, see rust_llvm_tools in MODULE.bazel.
            default = "@rust_llvm_tools//:llvm-profdata",
            allow_single_file = True,
            executable = True,
            cfg = "exec",
        ),
    },
    toolchains = ["@rules_rust//rust:toolchain_type"],
)

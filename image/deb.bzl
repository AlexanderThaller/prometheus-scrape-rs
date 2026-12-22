"""Unpacks a Debian package as a repository.

http_archive extracts only the outer `ar` container of a .deb. This also
extracts the data archive inside it, with Bazel's own decompressor, so nothing
is needed from the host.
"""

def _deb_archive_impl(rctx):
    rctx.download_and_extract(
        url = rctx.attr.urls,
        sha256 = rctx.attr.sha256,
        type = "deb",
        output = "deb",
    )
    rctx.extract("deb/data.tar.xz")
    rctx.delete("deb")
    rctx.file("BUILD.bazel", rctx.attr.build_file_content)

deb_archive = repository_rule(
    implementation = _deb_archive_impl,
    attrs = {
        "build_file_content": attr.string(mandatory = True),
        "sha256": attr.string(mandatory = True),
        "urls": attr.string_list(mandatory = True),
    },
)

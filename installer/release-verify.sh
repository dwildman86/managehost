# shellcheck shell=bash
#
# Signed releases: once /etc/managehost/release-signers lists the keys allowed
# to sign releases (OpenSSH "allowed signers" format), servers only update to a
# release tag signed by one of them. Someone who takes over the git host can
# push code, but can't make servers run it without a release key.
#
# Sourced by update.sh; needs git_ (git on the checkout) and MH_ETC.

RELEASE_SIGNERS="${MH_RELEASE_SIGNERS:-${MH_ETC}/release-signers}"

# Is a signed release required? (The file exists and lists at least one key.)
release_signing_required() {
    [[ -f "${RELEASE_SIGNERS}" ]] && grep -qvE '^[[:space:]]*(#|$)' "${RELEASE_SIGNERS}"
}

# Is this tag signed by an allowed key? Prints who signed it.
release_tag_verified() { # <tag>
    local tag="$1" out
    git_ show-ref --verify --quiet "refs/tags/${tag}" || return 1
    [[ "$(git_ cat-file -t "refs/tags/${tag}" 2>/dev/null)" == "tag" ]] || return 1   # a lightweight tag has no signature
    out="$(git_ -c gpg.ssh.program=ssh-keygen -c gpg.ssh.allowedSignersFile="${RELEASE_SIGNERS}" verify-tag --raw "refs/tags/${tag}" 2>&1)" || return 1
    grep -q '^Good "git" signature' <<< "${out}" || return 1
    sed -n 's/^Good "git" signature for \(.*\) with .*$/\1/p' <<< "${out}" | head -n 1
}

# The newest release tag (vX.Y.Z) signed by an allowed key, if any.
release_newest_verified() {
    local tag
    while IFS= read -r tag; do
        [[ "${tag}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
        if release_tag_verified "${tag}" > /dev/null; then
            echo "${tag}"
            return 0
        fi
    done < <(git_ tag --list 'v*' --sort=-v:refname)
    return 1
}

# Does HEAD carry a tag signed by an allowed key? Prints the tag.
release_head_verified() {
    local tag head
    head="$(git_ rev-parse HEAD)"
    while IFS= read -r tag; do
        [[ -n "${tag}" ]] || continue
        if release_tag_verified "${tag}" > /dev/null && [[ "$(git_ rev-parse "refs/tags/${tag}^{commit}")" == "${head}" ]]; then
            echo "${tag}"
            return 0
        fi
    done < <(git_ tag --points-at HEAD)
    return 1
}

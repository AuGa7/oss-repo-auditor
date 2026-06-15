# Security Policy

`oss-repo-auditor` is a local first-pass repository hygiene tool. It can help spot obvious secret-looking values, but it is not a replacement for a dedicated secret scanner or a professional security review.

## Supported versions

The latest version on the `main` branch is supported while the project is in early development.

## Reporting a vulnerability

Please open a private security advisory on GitHub if you find a vulnerability in the tool itself.

Do not include real credentials in public issues. If you need to share a reproduction, use fake values and a minimal sample repository.

## Handling exposed secrets

If this tool reports a value that may be a real secret:

1. Remove the value from the repository.
2. Rotate or revoke the credential.
3. Check commit history if the value was already pushed.
4. Replace real values with documented environment variables or safe examples.

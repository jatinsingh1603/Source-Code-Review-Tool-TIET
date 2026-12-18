# Helm golden renderings (E39-02)

`helm template codekavach deploy/helm/codekavach` output, one file per values set, compared by
`tests/unit/repo/test_helm_golden.py`. Record or refresh them with the Helm version named in
`deploy/helm/codekavach/Chart.yaml` (`codekavach.dev/tested-helm-version`):

    make helm-goldens

then read the diff before committing. Until a file is recorded its test skips and says so.

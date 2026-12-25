# Kubernetes (experimental)

The Kubernetes integration reads the service accounts of a cluster, their token secrets, the
role bindings that grant them access, and secret metadata.

This integration is experimental, and releases don't include it. To use it,
[build Ilune with the experimental tag](../contribute/development.md#experimental-connectors).
Its code and setup notes are in the
[`connectors/kubernetes` package](https://github.com/ilunesec/ilune/tree/main/connectors/kubernetes).
To propose a change or follow its progress, open or watch an issue in the
[Ilune issue tracker](https://github.com/ilunesec/ilune/issues).

# Admission fixtures

AdmissionReview requests as the kube-apiserver sends them
(admission.k8s.io/v1), written from the Kubernetes API reference: one pod
create with init containers and a name:tag@digest reference, one with tags,
one `kubectl debug` (an UPDATE of the pods/ephemeralcontainers
subresource, which carries the whole Pod), and a Deployment that the
webhook configuration should never send. The end-to-end script checks the
same cases against a real API server.

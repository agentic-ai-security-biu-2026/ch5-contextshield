"""Lab envelope keys for the offline tests: one per audience, as compose sets them."""
from common import envelope

KEYS = {"ENVELOPE_KEY_" + a.upper().replace("-", "_"): "k-" + a for a in envelope.AUDIENCES}

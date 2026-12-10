"""Safe validation errors for the common finding contract."""


class FindingValidationError(ValueError):
    """Invalid normalised evidence; messages identify fields, never raw values."""

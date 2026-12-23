"""A very small billing app."""


def outstanding_cents(conn, customer_id):
    """What the customer owes."""
    row = conn.execute(
        "SELECT COALESCE(SUM(amount_cents), 0) FROM invoices WHERE customer_id = ?",
        (customer_id,),
    ).fetchone()
    return row[0]


def format_money(cents):
    """Format an amount held in cents."""
    return f"${cents / 100:.2f}"

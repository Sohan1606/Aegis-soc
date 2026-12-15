"""Dashboard response helpers. Stats and chart API handlers are registered in backend.app."""
def severity_distribution(rows):
 return {name:sum(1 for row in rows if row.get('severity')==name) for name in ('CRITICAL','HIGH','MEDIUM','LOW','INFO')}

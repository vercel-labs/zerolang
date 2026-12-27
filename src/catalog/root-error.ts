/** Thrown when no catalog root may be used; the CLI entry reports it as a `catalog-unavailable` refusal. */
export class CatalogRootError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CatalogRootError";
  }
}

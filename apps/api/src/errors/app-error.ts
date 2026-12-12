export class AppError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    publicMessage: string,
  ) {
    super(publicMessage);
  }
}

import { Data } from "effect";

export class ConfigError extends Data.TaggedError("ConfigError")<{
  readonly stage: string;
  readonly reason: string;
}> {}

export class AuthError extends Data.TaggedError("AuthError")<{
  readonly reason: string;
}> {}

export class ValidationError extends Data.TaggedError("ValidationError")<{
  readonly method: string;
  readonly reason: string;
}> {}

export class ExtensionDisconnectedError extends Data.TaggedError("ExtensionDisconnectedError")<{
  readonly method: string;
  readonly reason: string;
}> {}

export class BridgeTimeoutError extends Data.TaggedError("BridgeTimeoutError")<{
  readonly requestId: string;
  readonly method: string;
  readonly timeoutMs: number;
}> {}

export class ExtensionRpcError extends Data.TaggedError("ExtensionRpcError")<{
  readonly method: string;
  readonly code: string;
  readonly message: string;
}> {}

export class DaemonTransportError extends Data.TaggedError("DaemonTransportError")<{
  readonly stage: string;
  readonly reason: string;
}> {}

export class ProtocolDecodeError extends Data.TaggedError("ProtocolDecodeError")<{
  readonly stage: string;
  readonly reason: string;
}> {}

export type BridgeError =
  | ConfigError
  | AuthError
  | ValidationError
  | ExtensionDisconnectedError
  | BridgeTimeoutError
  | ExtensionRpcError
  | DaemonTransportError
  | ProtocolDecodeError;

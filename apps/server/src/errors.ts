export type ApiErrorCode =
  | 'INVALID_REQUEST'
  | 'UNKNOWN_PROFILE'
  | 'INVALID_TARGET'
  | 'TARGET_LIMIT_EXCEEDED'
  | 'MIXED_ADDRESS_FAMILY'
  | 'UNSUPPORTED_OPTION'
  | 'INVALID_HOST'
  | 'FORBIDDEN_ORIGIN'
  | 'MISSING_CSRF_HEADER'
  | 'PRIVILEGE_REQUIRED'
  | 'SCAN_NOT_FOUND'
  | 'SCAN_ALREADY_RUNNING'
  | 'SCAN_NOT_READY'
  | 'BODY_TOO_LARGE'
  | 'UNSUPPORTED_MEDIA_TYPE'
  | 'NMAP_NOT_INSTALLED'
  | 'NMAP_FAILED'
  | 'SCAN_TIMEOUT'
  | 'SCAN_OUTPUT_LIMIT'
  | 'PARSE_FAILED';

export interface ApiErrorBody {
  error: {
    code: ApiErrorCode;
    message: string;
    details?: Record<string, unknown>;
  };
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: ApiErrorCode;
  readonly details?: Record<string, unknown>;

  constructor(
    status: number,
    code: ApiErrorCode,
    message: string,
    details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function errorBody(
  code: ApiErrorCode,
  message: string,
  details?: Record<string, unknown>,
): ApiErrorBody {
  const error: ApiErrorBody['error'] = { code, message };
  if (details !== undefined) {
    error.details = details;
  }
  return { error };
}

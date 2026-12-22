// The types of @dockvault/api. This part is written by hand; Schemas and Operations below are made from the routes of
// the vault this version belongs to.


/** What an operation takes: its path, query and headers, and its body, each required when the operation needs it. */
export type RequestOf<Name extends OperationName> =
    (Operations[Name] extends { path: infer Path } ? { path: Path } : {})
    & (Operations[Name] extends { query: infer Query } ? ({} extends Query ? { query?: Query } : { query: Query }) : {})
    & (Operations[Name] extends { headers: infer Named }
        ? ({} extends Named ? { headers?: Named & ExtraHeaders } : { headers: Named & ExtraHeaders })
        : { headers?: ExtraHeaders })
    & (Operations[Name] extends { body: infer Body } ? { body: Body }
        : Operations[Name] extends { body?: infer Body } ? { body?: Body } : {})
    & { signal?: AbortSignal };
export type ExtraHeaders = { [name: string]: string | number | boolean | null | undefined };

/** Every operation, as its method and path: 'GET /vaults/{vault_id}'. */
export type OperationName = keyof Operations;
/**
 * What an operation answers. `unknown` where the vault's route declares no shape, as most do not: check what you read.
 */
export type ResponseOf<Name extends OperationName> = Operations[Name]['response'];

type Arguments<Name extends OperationName> =
    {} extends RequestOf<Name> ? [request?: RequestOf<Name>] : [request: RequestOf<Name>];

export interface VaultClient {
    /**
     * Send an operation and read its answer: JSON read, text as it is, null when empty. Rejects with a VaultApiError on
     * a refusal, and with a SyntaxError when the answer says it is JSON and is not (one cut short on the way).
     */
    call<Name extends OperationName>(operation: Name, ...request: Arguments<Name>): Promise<ResponseOf<Name>>;
    /** Send an operation and get the response unread, whatever its status: for downloads and streams. */
    raw<Name extends OperationName>(operation: Name, ...request: Arguments<Name>): Promise<Response>;
}

export interface VaultClientOptions {
    /** The vault's address, with the path it is served under if there is one. */
    baseUrl: string | URL;
    /** The session's token, or what answers it for each request (null for none). */
    token?: string | null | (() => string | null | Promise<string | null>);
    /** Headers of every request. */
    headers?: { [name: string]: string };
    /** Used in place of the platform's fetch. */
    fetch?: (url: string, init: RequestInit) => Promise<Response>;
}
export function createVaultClient(options: VaultClientOptions): VaultClient;

/** `call` rejects with it when the vault answers a status outside 200 to 299. */
export class VaultApiError extends Error {
    constructor(operation: string, response: Response, body: unknown);
    readonly isVaultApiError: true;
    readonly operation: string;
    readonly status: number;
    readonly headers: Headers;
    readonly body: unknown;
    readonly detail: unknown;
    /** The refusal's name for programs, where the vault gives one. */
    readonly reason: string | null;
}

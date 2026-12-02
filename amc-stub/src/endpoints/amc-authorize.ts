import { APIGatewayProxyEvent, APIGatewayProxyResult } from "aws-lambda";
import { logger } from "../../logger.ts";
import {
  CodedError,
  errorResult,
  successfulHtmlResult,
  successfulJsonResult,
} from "../helpers/result-helper.ts";
import { AMCActionNames, AMCScopes, HttpMethod } from "../types/enums.ts";
import { base64url, compactDecrypt, decodeJwt, importPKCS8 } from "jose";
import { processJoseError } from "../helpers/error-helper.ts";
import { validateCompositeJWT } from "../helpers/jwt-validator.ts";
import renderAmcAuthorize from "./render-amc-authorize.ts";
import { randomBytes } from "crypto";
import {
  AMCAuthorizationResult,
  AMCAuthorizeResponse,
  AMCAction,
  AMCActionErrorDetails,
  ParsedBody,
  AccountInterventionType,
} from "../types/types.ts";
import { putAMCAuthorizationResultWithAuthCode } from "../../services/dynamodb-service.ts";
import { deleteAccount } from "../../services/account-management-api-service.ts";

export const handler = async (
  event: APIGatewayProxyEvent
): Promise<APIGatewayProxyResult> => {
  switch (event.httpMethod) {
    case HttpMethod.GET:
      return get(event);
    case HttpMethod.POST:
      return post(event);
    default:
      throw methodNotAllowedError(event.httpMethod);
  }
};

async function get(event: APIGatewayProxyEvent) {
  logger.info("AMC Authorize GET endpoint invoked!");

  if (event.queryStringParameters == null) {
    throw new CodedError(400, "Query string parameters are null");
  }

  const encryptedJwt = event.queryStringParameters["request"] as string;
  if (!encryptedJwt) {
    throw new CodedError(400, "Request query string parameter not found");
  }

  if (!event.queryStringParameters["scope"]) {
    throw new CodedError(400, "scope query string parameter not found");
  }

  if (!event.queryStringParameters["redirect_uri"]) {
    throw new CodedError(400, "redirect_uri query string parameter not found");
  }

  const amcPrivateEncryptionKey = process.env.AMC_PRIVATE_ENCRYPTION_KEY;
  if (!amcPrivateEncryptionKey) {
    throw new CodedError(500, "Private encryption key not found");
  }
  const privateKey = await importPKCS8(amcPrivateEncryptionKey, "RSA-OAEP-256");

  let plaintext, protectedHeader;
  try {
    ({ plaintext, protectedHeader } = await compactDecrypt(
      encryptedJwt,
      privateKey
    ));
  } catch (error) {
    processJoseError(error);
  }

  if (plaintext === undefined || protectedHeader === undefined) {
    throw new CodedError(500, "compactDecrypt returned undefined values");
  }

  if (!protectedHeader.kid) {
    throw new CodedError(400, "JAR header is missing kid");
  }

  const textDecoder = new TextDecoder();
  const encodedJwt = textDecoder.decode(plaintext);

  const parsedRequestOrError = await validateCompositeJWT(encodedJwt);

  if (typeof parsedRequestOrError === "string") {
    logger.error("JWT validation failed", { error: parsedRequestOrError });
    throw new CodedError(400, parsedRequestOrError);
  }

  const scope = parsedRequestOrError.payload.scope as AMCScopes;
  const accountDataApiAccessToken = decodeJwt(encodedJwt)
    .account_data_api_access_token as string;

  return successfulHtmlResult(
    200,
    renderAmcAuthorize(
      protectedHeader.alg,
      parsedRequestOrError.payload,
      scope,
      accountDataApiAccessToken
    )
  );
}

async function post(event: APIGatewayProxyEvent) {
  logger.info("AMC Authorize POST endpoint invoked!");

  if (event.body == null) {
    throw new CodedError(400, "Missing request body");
  }

  const urlParams = new URLSearchParams(event.body);
  const parsedBody = {
    ...Object.fromEntries(urlParams),
    "account-interventions": urlParams.getAll(
      "account-interventions"
    ) as AccountInterventionType[],
  } as unknown as ParsedBody;

  const redirectUri = parsedBody["redirect_uri"];
  if (!redirectUri) {
    throw new CodedError(500, "redirect_uri not found");
  }

  const state = parsedBody.state;
  if (!state) {
    throw new CodedError(500, "state not found");
  }

  if (
    parsedBody.scope === AMCScopes.ACCOUNT_DELETE &&
    parsedBody.response === "success" &&
    parsedBody["delete-account"] === "yes"
  ) {
    try {
      await deleteAccount(
        parsedBody.public_sub,
        parsedBody.account_data_api_access_token
      );
    } catch (error) {
      return errorResult(error);
    }
  }

  const authCode = base64url.encode(randomBytes(32));

  const url = new URL(redirectUri);
  url.searchParams.append("state", state);
  url.searchParams.append("code", authCode);

  const amcAuthorizationResult: AMCAuthorizationResult = buildAMCOutcome(
    parsedBody.sub,
    parsedBody.response,
    parsedBody.email,
    parsedBody.scope,
    parsedBody["account-interventions"]
  );

  try {
    await putAMCAuthorizationResultWithAuthCode(
      authCode,
      amcAuthorizationResult
    );
  } catch (error) {
    throw new CodedError(
      500,
      `dynamoDb error on storing reverification with auth code: ${error}`
    );
  }

  return successfulJsonResult(
    302,
    {
      message: `Redirecting to ${url.toString()}`,
    },
    {
      Location: url.toString(),
    }
  );
}

function methodNotAllowedError(method: string) {
  const sanitizedMethod = method?.replaceAll(/[\r\n\t]/g, "_") || "unknown";
  logger.info(`${sanitizedMethod} not allowed`);
  return new CodedError(405, `Method ${sanitizedMethod} not allowed`);
}

function buildAMCOutcome(
  sub: string,
  response: AMCAuthorizeResponse,
  email: string,
  scope: AMCScopes,
  accountInterventions?: AccountInterventionType[]
): AMCAuthorizationResult {
  const randomOutcomeId = base64url.encode(randomBytes(32));
  const isSuccess = response === "success";
  const isAccountDelete = scope === AMCScopes.ACCOUNT_DELETE;

  const action: AMCAction = {
    action: isAccountDelete ? AMCActionNames.ACCOUNT_DELETE : scope,
    startedAt: Date.now(),
    completedAt: Date.now(),
    success: isSuccess,
    details: isSuccess
      ? {}
      : buildErrorDetails(scope, response, accountInterventions),
  };

  const actions =
    isAccountDelete && !isSuccess
      ? [buildCompletedAction(AMCActionNames.TESTING), action]
      : [action];

  return {
    sub: sub,
    outcome_id: randomOutcomeId,
    email,
    scope,
    success: isSuccess,
    actions,
  };
}

function buildCompletedAction(action: string): AMCAction {
  return {
    action,
    startedAt: Date.now(),
    completedAt: Date.now(),
    success: true,
    details: {},
  };
}

function buildErrorDetails(
  scope: AMCScopes,
  response: AMCAuthorizeResponse,
  accountInterventions?: AccountInterventionType[]
): AMCActionErrorDetails {
  const hasInterventions =
    accountInterventions &&
    accountInterventions.length > 0 &&
    !accountInterventions.every((i) => i === "none");

  if (hasInterventions) {
    return {
      error: {
        code: 1004,
        description: "AccountHasInterventions",
      },
      accountInterventionsStatus: {
        state: {
          blocked: accountInterventions.includes("blocked"),
          reproveIdentity: accountInterventions.includes("reprove-identity"),
          resetPassword: accountInterventions.includes("reset-password"),
          suspended: accountInterventions.includes("suspended"),
        },
      },
    };
  }

  const errorDescription = getErrorDescription(scope, response);
  return {
    error: {
      code: 1001,
      description: errorDescription,
    },
  };
}

function getErrorDescription(
  scope: AMCScopes,
  response: AMCAuthorizeResponse
): string {
  const descriptions: Record<AMCScopes, Record<string, string>> = {
    [AMCScopes.PASSKEY_CREATE]: {
      failure: "JourneyFailed",
      back: "UserBackedOutOfJourney",
      skip: "UserAbortedJourney",
    },
    [AMCScopes.ACCOUNT_DELETE]: {
      back: "UserBackedOutOfJourney",
      abort: "UserAbortedJourney",
    },
  };

  const description = descriptions[scope]?.[response];
  if (!description) {
    throw new CodedError(
      500,
      `Cannot find error description for response: ${response}`
    );
  }
  return description;
}

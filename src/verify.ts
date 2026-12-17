import type { Verification } from './types.js';

/** High-impact actions we ask IAM to *simulate*. SimulatePrincipalPolicy never executes them. */
const DANGEROUS_ACTIONS = [
  'iam:AttachUserPolicy',
  'iam:CreateAccessKey',
  's3:DeleteBucket',
  'ec2:TerminateInstances',
  'rds:DeleteDBInstance',
];

export interface CapabilityInput {
  attachedPolicies?: string[];
  /** action -> whether the simulator says it is allowed. */
  simulate?: Record<string, boolean>;
}

/** Pure, testable: decide admin + a human summary from what IAM told us. */
export function classifyCapability(input: CapabilityInput): { admin: boolean; capability: string } {
  const policies = input.attachedPolicies ?? [];

  if (policies.some((p) => /AdministratorAccess/i.test(p)) || policies.includes('*')) {
    return { admin: true, capability: 'administrator access' };
  }

  const allowed = Object.entries(input.simulate ?? {})
    .filter(([, ok]) => ok)
    .map(([action]) => action);

  if (allowed.length > 0) {
    const destructive = allowed.some((a) => /Delete|Terminate|AttachUserPolicy|CreateAccessKey/i.test(a));

    return {
      admin: destructive,
      capability: `can ${allowed.slice(0, 3).join(', ')}${allowed.length > 3 ? '…' : ''}`,
    };
  }

  if (policies.length > 0) {
    return { admin: false, capability: `attached: ${policies.slice(0, 3).join(', ')}` };
  }

  return { admin: false, capability: 'permissions could not be read with this key' };
}

/**
 * Test one AWS key against the owner's own account. Read-only: GetCallerIdentity to confirm it is
 * live and whose it is, then a best-effort permission read. Never calls a mutating API.
 */
export async function verifyAwsKey(
  accessKeyId: string,
  secretAccessKey: string,
  region = 'us-east-1',
): Promise<Verification> {
  let STSClient: any;
  let GetCallerIdentityCommand: any;
  let IAMClient: any;
  let iam: any;

  try {
    ({ STSClient, GetCallerIdentityCommand } = await import('@aws-sdk/client-sts'));
    iam = await import('@aws-sdk/client-iam');
    IAMClient = iam.IAMClient;
  } catch {
    return {
      provider: 'aws',
      live: false,
      error: 'install @aws-sdk/client-sts and @aws-sdk/client-iam to use --verify',
    };
  }

  const credentials = { accessKeyId, secretAccessKey };
  const sts = new STSClient({ region, credentials });

  let identity: string | undefined;

  try {
    const res = await sts.send(new GetCallerIdentityCommand({}));

    identity = res.Arn;
  } catch (err: any) {
    const name = err?.name ?? '';

    if (/InvalidClientTokenId|SignatureDoesNotMatch|ExpiredToken|AccessDenied/i.test(name)) {
      return { provider: 'aws', live: false };
    }

    return { provider: 'aws', live: false, error: name || 'could not reach AWS' };
  }

  // Live. Try to read what it can do — this needs IAM read perms the key may not have.
  const userName = identity?.match(/user\/(.+)$/)?.[1];
  const client = new IAMClient({ region, credentials });

  let attachedPolicies: string[] | undefined;
  let simulate: Record<string, boolean> | undefined;

  if (userName) {
    try {
      const out = await client.send(
        new iam.ListAttachedUserPoliciesCommand({ UserName: userName }),
      );

      attachedPolicies = (out.AttachedPolicies ?? []).map((p: any) => p.PolicyName).filter(Boolean);
    } catch {
      /* no IAM read access with this key */
    }
  }

  try {
    const out = await client.send(
      new iam.SimulatePrincipalPolicyCommand({
        PolicySourceArn: identity,
        ActionNames: DANGEROUS_ACTIONS,
      }),
    );

    simulate = {};
    for (const r of out.EvaluationResults ?? []) {
      simulate[r.EvalActionName] = r.EvalDecision === 'allowed';
    }
  } catch {
    /* cannot simulate without iam:SimulatePrincipalPolicy */
  }

  const { admin, capability } = classifyCapability({ attachedPolicies, simulate });

  return { provider: 'aws', live: true, identity, admin, capability };
}

#!/usr/bin/env bash
# Usage: integ/fixture/setup.sh [--delete] [main] [codes] [devices] [janitor]   (no sections = all four)
# Creates whatever is missing and leaves existing resources alone, except the janitor, which it updates.
# With --delete, deletes the named sections instead, after you type the account ID to confirm.
# Creating the standing users needs E2E_PASSWORD and E2E_MAILBOX_PASSWORD.
set -euo pipefail
shopt -s inherit_errexit 2>/dev/null || true

HERE=$(cd "$(dirname "$0")" && pwd)
REGION=us-east-1
REPLICA_REGION=us-west-2
PREFIX=v10-sdk-integ
TAG=v10-sdk-integ-fixture
STANDING_USER=v10-sdk-integ-smoke1
MAILBOX_USER=v10-sdk-integ-mailbox
FLOWS=(ALLOW_USER_AUTH ALLOW_USER_SRP_AUTH ALLOW_USER_PASSWORD_AUTH ALLOW_REFRESH_TOKEN_AUTH)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

DELETE=
if [ "${1:-}" = --delete ]; then
  DELETE=yes
  shift
fi
sections=("$@")
[ ${#sections[@]} -eq 0 ] && sections=(main codes devices janitor)
wants() { local s; for s in "${sections[@]}"; do [ "$s" = "$1" ] && return 0; done; return 1; }

for candidate in "$HOME/.local/bin/aws" $(which -a aws 2>/dev/null); do
  if "$candidate" cognito-idp create-user-pool --generate-cli-skeleton 2>/dev/null | grep -q KeyConfiguration; then
    AWS_CLI=$candidate
    break
  fi
done
[ -n "${AWS_CLI:-}" ] || { echo "No aws CLI with Cognito multi-Region support found. Install the latest AWS CLI v2." >&2; exit 1; }
aws() { "$AWS_CLI" "$@"; }
log() { echo "==> $*" >&2; }

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
CALLER_ROLE=$(aws sts get-caller-identity --query Arn --output text | sed -E 's#^arn:aws:sts::([0-9]+):assumed-role/([^/]+)/.*#arn:aws:iam::\1:role/\2#')
log "Account $ACCOUNT as $CALLER_ROLE"

find_pool() {
  local id
  for id in $(aws cognito-idp list-user-pools --region "$REGION" --max-results 60 --query 'UserPools[].Id' --output text); do
    if [ "$(aws cognito-idp describe-user-pool --region "$REGION" --user-pool-id "$id" --query "UserPool.UserPoolTags.\"$TAG\"" --output text)" = "$1" ]; then
      echo "$id"
      return
    fi
  done
}

pool_arn() { echo "arn:aws:cognito-idp:$REGION:$ACCOUNT:userpool/$1"; }

replica_status() {
  aws cognito-idp list-user-pool-replicas --region "$REGION" --user-pool-id "$1" \
    --query "UserPoolReplicas[?RegionName=='$REPLICA_REGION'].Status | [0]" --output text
}

ensure_role() {
  local name=$1 policy=${2:-}
  if aws iam get-role --role-name "$name" >/dev/null 2>&1; then
    log "Role $name exists"
    return
  fi
  log "Creating role $name"
  aws iam create-role --role-name "$name" --tags Key=Project,Value=$PREFIX \
    --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
  aws iam attach-role-policy --role-name "$name" --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
  [ -n "$policy" ] && aws iam put-role-policy --role-name "$name" --policy-name "$name" --policy-document "$policy"
  sleep 10
}

package() {
  local source=$1
  local out=$WORK/$(basename "$source").zip dir
  dir=$(mktemp -d -p "$WORK") || return 1
  if [ -d "$HERE/lambdas/$source" ]; then
    cp "$HERE/lambdas/$source"/* "$dir/" || return 1
    (cd "$dir" && npm install --omit=dev --no-audit --no-fund >/dev/null) || { echo "npm install failed for $source" >&2; return 1; }
  else
    cp "$HERE/lambdas/$source.mjs" "$dir/index.mjs" || return 1
  fi
  (cd "$dir" && zip -qr "$out" .) || return 1
  echo "$out"
}

ensure_function() {
  local name=$1 source=$2 role=$3 region=$4 timeout=${5:-3} env=${6:-}
  if aws lambda get-function --region "$region" --function-name "$name" >/dev/null 2>&1; then
    log "Function $name exists in $region"
    return
  fi
  log "Creating function $name in $region"
  local zip
  zip=$(package "$source") || exit 1
  aws lambda create-function --region "$region" --function-name "$name" --runtime nodejs20.x \
    --handler index.handler --role "arn:aws:iam::$ACCOUNT:role/$role" --timeout "$timeout" \
    --zip-file "fileb://$zip" ${env:+--environment "$env"} --tags Project=$PREFIX >/dev/null
  aws lambda wait function-active-v2 --region "$region" --function-name "$name"
  [ "$name" = $PREFIX-janitor ] || allow_cognito "$name" "$region"
}

allow_cognito() {
  aws lambda add-permission --region "$2" --function-name "$1" --statement-id cognito-$PREFIX \
    --action lambda:InvokeFunction --principal cognito-idp.amazonaws.com --source-account "$ACCOUNT" >/dev/null 2>&1 || true
}

create_key() {
  local alias=alias/$PREFIX-$1 description=$2 multi=$3 policy
  policy=$(cat <<JSON
{"Version":"2012-10-17","Statement":[
 {"Sid":"Admins","Effect":"Allow","Principal":{"AWS":["arn:aws:iam::$ACCOUNT:root","$CALLER_ROLE"]},"Action":"kms:*","Resource":"*"},
 {"Sid":"Cognito","Effect":"Allow","Principal":{"Service":["cognito-idp.amazonaws.com","identitystore.amazonaws.com"]},
  "Action":["kms:Encrypt","kms:Decrypt","kms:ReEncrypt*","kms:GenerateDataKey*","kms:DescribeKey","kms:CreateGrant"],"Resource":"*",
  "Condition":{"StringEquals":{"aws:SourceAccount":"$ACCOUNT"}}}]}
JSON
)
  local key
  if key=$(aws kms describe-key --region "$REGION" --key-id "$alias" --query KeyMetadata.Arn --output text 2>"$WORK/kms.err"); then
    log "Reusing key $alias"
  elif ! grep -q NotFoundException "$WORK/kms.err"; then
    cat "$WORK/kms.err" >&2
    return 1
  else
    key=$(aws kms create-key --region "$REGION" --description "$description" --policy "$policy" \
      ${multi:+--multi-region} --tags TagKey=Project,TagValue=$PREFIX --query KeyMetadata.Arn --output text) || return 1
    aws kms create-alias --region "$REGION" --alias-name "$alias" --target-key-id "$key" || return 1
  fi
  if [ -n "$multi" ] && ! aws kms describe-key --region "$REPLICA_REGION" --key-id "${key/:$REGION:/:$REPLICA_REGION:}" >/dev/null 2>&1; then
    aws kms replicate-key --region "$REGION" --key-id "$key" --replica-region "$REPLICA_REGION" --policy "$policy" >/dev/null || return 1
  fi
  echo "$key"
}

assert_cmk() {
  [ "$(aws cognito-idp describe-user-pool --region "$REGION" --user-pool-id "$1" --query UserPool.KeyConfiguration.KeyType --output text)" = CUSTOMER_MANAGED_KEY ] \
    || { echo "Pool $1 lost its customer managed key" >&2; exit 1; }
}

ensure_user() {
  local pool=$1 client=$2 username=$3 password=$4 confirm=${5:-}
  if aws cognito-idp admin-get-user --region "$REGION" --user-pool-id "$pool" --username "$username" >/dev/null 2>&1; then
    log "User $username exists"
    return
  fi
  [ -n "$password" ] || { echo "Set the password for $username to create it" >&2; exit 1; }
  log "Creating user $username"
  aws cognito-idp sign-up --region "$REGION" --client-id "$client" --username "$username" --password "$password" \
    --user-attributes Name=email,Value="$username@example.com" >/dev/null
  [ -n "$confirm" ] && aws cognito-idp admin-confirm-sign-up --region "$REGION" --user-pool-id "$pool" --username "$username"
  return 0
}

client_id() {
  aws cognito-idp list-user-pool-clients --region "$REGION" --user-pool-id "$1" --max-results 60 \
    --query "UserPoolClients[?ClientName=='$2'].ClientId | [0]" --output text
}

ensure_client() {
  local pool=$1 name=$2; shift 2
  local id
  id=$(client_id "$pool" "$name")
  if [ "$id" = None ] || [ -z "$id" ]; then
    log "Creating client $name"
    id=$(aws cognito-idp create-user-pool-client --region "$REGION" --user-pool-id "$pool" --client-name "$name" \
      --enable-token-revocation "$@" --query UserPoolClient.ClientId --output text)
  fi
  echo "$id"
}

PASSWORD_POLICY='"PasswordPolicy":{"MinimumLength":8,"RequireUppercase":true,"RequireLowercase":true,"RequireNumbers":true,"RequireSymbols":true,"TemporaryPasswordValidityDays":7}'

setup_main() {
  ensure_role $PREFIX-lambda
  ensure_function $PREFIX-presignup presignup $PREFIX-lambda "$REGION"
  ensure_function $PREFIX-presignup presignup $PREFIX-lambda "$REPLICA_REGION"

  MAIN_POOL=$(find_pool main)
  if [ -z "$MAIN_POOL" ]; then
    local key
    log "Creating the main pool's multi-Region key"
    key=$(create_key main "$PREFIX user pool encryption" yes) || exit 1
    log "Creating the main pool"
    MAIN_POOL=$(aws cognito-idp create-user-pool --region "$REGION" --query UserPool.Id --output text --cli-input-json "$(cat <<JSON
{"PoolName":"$PREFIX-main","UserPoolTier":"ESSENTIALS",
 "KeyConfiguration":{"KeyType":"CUSTOMER_MANAGED_KEY","KmsKeyArn":"$key"},"IssuerConfiguration":{"Type":"UPDATED"},
 "Policies":{$PASSWORD_POLICY,"SignInPolicy":{"AllowedFirstAuthFactors":["PASSWORD","WEB_AUTHN"]}},
 "LambdaConfig":{"PreSignUp":"arn:aws:lambda:$REGION:$ACCOUNT:function:$PREFIX-presignup"},
 "AutoVerifiedAttributes":["email"],"AdminCreateUserConfig":{"AllowAdminCreateUserOnly":false},
 "AccountRecoverySetting":{"RecoveryMechanisms":[{"Priority":1,"Name":"verified_email"}]},
 "UserPoolTags":{"Project":"$PREFIX","$TAG":"main"}}
JSON
)")
    aws cognito-idp set-user-pool-mfa-config --region "$REGION" --user-pool-id "$MAIN_POOL" --mfa-configuration OPTIONAL \
      --software-token-mfa-configuration Enabled=true \
      --web-authn-configuration RelyingPartyId=localhost,UserVerification=required,FactorConfiguration=SINGLE_FACTOR >/dev/null
    assert_cmk "$MAIN_POOL"
  fi
  log "Main pool $MAIN_POOL"

  MAIN_PUBLIC=$(ensure_client "$MAIN_POOL" $PREFIX-public --no-generate-secret --explicit-auth-flows "${FLOWS[@]}")
  MAIN_SECRET_CLIENT=$(ensure_client "$MAIN_POOL" $PREFIX-confidential --generate-secret --explicit-auth-flows "${FLOWS[@]}")

  local replica
  replica=$(replica_status "$MAIN_POOL")
  if [ "$replica" = None ]; then
    log "Creating the $REPLICA_REGION replica"
    aws cognito-idp create-user-pool-replica --region "$REGION" --user-pool-id "$MAIN_POOL" --region-name "$REPLICA_REGION" >/dev/null
    replica=CREATING
  fi
  while [ "$replica" = CREATING ]; do
    log "Waiting for the replica ($replica)"
    sleep 30
    replica=$(replica_status "$MAIN_POOL")
  done
  if [ "$replica" = INACTIVE ]; then
    log "Activating the replica"
    aws cognito-idp update-user-pool-replica --region "$REGION" --user-pool-id "$MAIN_POOL" --region-name "$REPLICA_REGION" --status ACTIVE >/dev/null
  fi
  assert_cmk "$MAIN_POOL"

  ensure_user "$MAIN_POOL" "$MAIN_PUBLIC" $STANDING_USER "${E2E_PASSWORD:-}"
}

setup_codes() {
  CODES_POOL=$(find_pool codes)
  if [ -z "$CODES_POOL" ]; then
    local key
    log "Creating the code encryption key"
    key=$(create_key codes "$PREFIX code encryption" "") || exit 1
    ensure_role $PREFIX-codes-lambda "$(cat <<JSON
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":"kms:Decrypt","Resource":"$key"},
 {"Effect":"Allow","Action":["cognito-idp:AdminGetUser","cognito-idp:AdminUpdateUserAttributes"],"Resource":"arn:aws:cognito-idp:$REGION:$ACCOUNT:userpool/*",
  "Condition":{"StringEquals":{"aws:ResourceTag/$TAG":"codes"}}}]}
JSON
)"
    local fn
    for fn in presignup define create verify; do
      ensure_function $PREFIX-codes-$fn codes-$fn $PREFIX-codes-lambda "$REGION"
    done
    ensure_function $PREFIX-codes-mailbox mailbox $PREFIX-codes-lambda "$REGION" 10 \
      "{\"Variables\":{\"KEY_ID\":\"$key\",\"KEY_ARN\":\"$key\",\"MAILBOX_USER\":\"$MAILBOX_USER\"}}"

    local lambda="arn:aws:lambda:$REGION:$ACCOUNT:function:$PREFIX-codes" settings
    settings=$(cat <<JSON
"UserPoolTier":"ESSENTIALS",
 "LambdaConfig":{"PreSignUp":"$lambda-presignup","DefineAuthChallenge":"$lambda-define","CreateAuthChallenge":"$lambda-create",
  "VerifyAuthChallengeResponse":"$lambda-verify","CustomEmailSender":{"LambdaVersion":"V1_0","LambdaArn":"$lambda-mailbox"},"KMSKeyID":"$key"},
 "AutoVerifiedAttributes":["email"],"AdminCreateUserConfig":{"AllowAdminCreateUserOnly":false},
 "AccountRecoverySetting":{"RecoveryMechanisms":[{"Priority":1,"Name":"verified_email"},{"Priority":2,"Name":"verified_phone_number"}]},
 "UserPoolTags":{"Project":"$PREFIX","$TAG":"codes"}
JSON
)
    log "Creating the codes pool"
    CODES_POOL=$(aws cognito-idp create-user-pool --region "$REGION" --query UserPool.Id --output text --cli-input-json \
      "{\"PoolName\":\"$PREFIX-codes\",\"Policies\":{$PASSWORD_POLICY,\"SignInPolicy\":{\"AllowedFirstAuthFactors\":[\"PASSWORD\"]}},
        \"Schema\":[{\"Name\":\"codes\",\"AttributeDataType\":\"String\",\"Mutable\":true,\"StringAttributeConstraints\":{\"MinLength\":\"0\",\"MaxLength\":\"2048\"}}],$settings}")
    aws cognito-idp update-user-pool --region "$REGION" --cli-input-json \
      "{\"UserPoolId\":\"$CODES_POOL\",\"Policies\":{$PASSWORD_POLICY,\"SignInPolicy\":{\"AllowedFirstAuthFactors\":[\"PASSWORD\",\"EMAIL_OTP\"]}},$settings}"
  fi
  log "Codes pool $CODES_POOL"

  CODES_PUBLIC=$(ensure_client "$CODES_POOL" $PREFIX-codes-public --no-generate-secret --explicit-auth-flows ALLOW_CUSTOM_AUTH "${FLOWS[@]}")
  ensure_user "$CODES_POOL" "$CODES_PUBLIC" $MAILBOX_USER "${E2E_MAILBOX_PASSWORD:-}" confirm
}

setup_devices() {
  ensure_role $PREFIX-lambda
  ensure_function $PREFIX-presignup presignup $PREFIX-lambda "$REGION"

  DEVICES_POOL=$(find_pool devices)
  if [ -z "$DEVICES_POOL" ]; then
    log "Creating the devices pool"
    DEVICES_POOL=$(aws cognito-idp create-user-pool --region "$REGION" --query UserPool.Id --output text --cli-input-json "$(cat <<JSON
{"PoolName":"$PREFIX-devices","UserPoolTier":"ESSENTIALS",
 "Policies":{$PASSWORD_POLICY},
 "LambdaConfig":{"PreSignUp":"arn:aws:lambda:$REGION:$ACCOUNT:function:$PREFIX-presignup"},
 "DeviceConfiguration":{"ChallengeRequiredOnNewDevice":true,"DeviceOnlyRememberedOnUserPrompt":false},
 "AutoVerifiedAttributes":["email"],"AdminCreateUserConfig":{"AllowAdminCreateUserOnly":false},
 "AccountRecoverySetting":{"RecoveryMechanisms":[{"Priority":1,"Name":"verified_email"}]},
 "UserPoolTags":{"Project":"$PREFIX","$TAG":"devices"}}
JSON
)")
    aws cognito-idp set-user-pool-mfa-config --region "$REGION" --user-pool-id "$DEVICES_POOL" --mfa-configuration ON \
      --software-token-mfa-configuration Enabled=true >/dev/null
  fi
  log "Devices pool $DEVICES_POOL"

  DEVICES_PUBLIC=$(ensure_client "$DEVICES_POOL" $PREFIX-devices-public --no-generate-secret --explicit-auth-flows "${FLOWS[@]}")
}

setup_janitor() {
  local pools=() arns=() keys=() kind id key
  for kind in main codes devices; do
    id=$(find_pool $kind)
    [ -n "$id" ] || continue
    pools+=("$id")
    arns+=("\"$(pool_arn "$id")\"")
    key=$(aws cognito-idp describe-user-pool --region "$REGION" --user-pool-id "$id" --query UserPool.KeyConfiguration.KmsKeyArn --output text)
    [ "$key" = None ] || keys+=("\"$key\"")
  done
  [ ${#pools[@]} -gt 0 ] || { echo "No fixture pools found for the janitor" >&2; exit 1; }
  local policy
  policy="{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"cognito-idp:ListUsers\",\"cognito-idp:AdminDeleteUser\"],\"Resource\":[$(IFS=,; echo "${arns[*]}")]}"
  [ ${#keys[@]} -gt 0 ] && policy+=",{\"Effect\":\"Allow\",\"Action\":\"kms:Decrypt\",\"Resource\":[$(IFS=,; echo "${keys[*]}")]}"
  policy+="]}"
  local env="{\"Variables\":{\"POOL_IDS\":\"$(IFS=,; echo "${pools[*]}")\",\"KEEP_USERS\":\"$STANDING_USER,$MAILBOX_USER\",\"MAX_AGE_HOURS\":\"24\"}}"

  ensure_role $PREFIX-janitor "$policy"
  aws iam put-role-policy --role-name $PREFIX-janitor --policy-name $PREFIX-janitor --policy-document "$policy"
  if aws lambda get-function --region "$REGION" --function-name $PREFIX-janitor >/dev/null 2>&1; then
    log "Updating function $PREFIX-janitor"
    local zip
    zip=$(package janitor) || exit 1
    aws lambda update-function-code --region "$REGION" --function-name $PREFIX-janitor --zip-file "fileb://$zip" >/dev/null
    aws lambda wait function-updated-v2 --region "$REGION" --function-name $PREFIX-janitor
    aws lambda update-function-configuration --region "$REGION" --function-name $PREFIX-janitor --environment "$env" >/dev/null
    aws lambda wait function-updated-v2 --region "$REGION" --function-name $PREFIX-janitor
  else
    ensure_function $PREFIX-janitor janitor $PREFIX-janitor "$REGION" 120 "$env"
  fi

  local rule
  rule=$(aws events put-rule --region "$REGION" --name $PREFIX-janitor --schedule-expression 'rate(1 day)' \
    --query RuleArn --output text)
  aws lambda add-permission --region "$REGION" --function-name $PREFIX-janitor --statement-id events-$PREFIX-janitor \
    --action lambda:InvokeFunction --principal events.amazonaws.com --source-arn "$rule" >/dev/null 2>&1 || true
  aws events put-targets --region "$REGION" --rule $PREFIX-janitor \
    --targets "Id=janitor,Arn=arn:aws:lambda:$REGION:$ACCOUNT:function:$PREFIX-janitor" >/dev/null
  log "Janitor runs daily on ${pools[*]}"
}

unless_missing() {
  "$@" >/dev/null 2>"$WORK/delete.err" && return 0
  grep -q -e NotFound -e NoSuchEntity "$WORK/delete.err" && return 0
  cat "$WORK/delete.err" >&2
  return 1
}

delete_function() {
  log "Deleting function $1 in $2"
  unless_missing aws lambda delete-function --region "$2" --function-name "$1"
}

delete_role() {
  local name=$1 policy
  aws iam get-role --role-name "$name" >/dev/null 2>&1 || return 0
  log "Deleting role $name"
  for policy in $(aws iam list-role-policies --role-name "$name" --query PolicyNames --output text); do
    aws iam delete-role-policy --role-name "$name" --policy-name "$policy"
  done
  for policy in $(aws iam list-attached-role-policies --role-name "$name" --query 'AttachedPolicies[].PolicyArn' --output text); do
    aws iam detach-role-policy --role-name "$name" --policy-arn "$policy"
  done
  aws iam delete-role --role-name "$name"
}

describe_key() {
  local out
  if out=$(aws kms describe-key --region "$1" --key-id "$2" --query "KeyMetadata.$3" --output text 2>"$WORK/kms.err"); then
    echo "$out"
    return 0
  fi
  grep -q NotFoundException "$WORK/kms.err" && return 0
  cat "$WORK/kms.err" >&2
  return 1
}

schedule_key_deletion() {
  local state
  state=$(describe_key "$1" "$2" KeyState) || return 1
  case $state in
    ''|PendingDeletion|PendingReplicaDeletion) return 0 ;;
  esac
  log "Scheduling deletion of $2 in $1"
  aws kms schedule-key-deletion --region "$1" --key-id "$2" --pending-window-in-days 30 >/dev/null
}

delete_key() {
  local alias=alias/$PREFIX-$1 key
  key=$(describe_key "$REGION" "$alias" Arn) || exit 1
  [ -n "$key" ] || return 0
  schedule_key_deletion "$REPLICA_REGION" "${key/:$REGION:/:$REPLICA_REGION:}" || exit 1
  schedule_key_deletion "$REGION" "$key" || exit 1
  aws kms delete-alias --region "$REGION" --alias-name "$alias"
}

delete_pool() {
  local id
  id=$(find_pool "$1")
  [ -n "$id" ] || return 0
  log "Deleting the $1 pool $id"
  aws cognito-idp delete-user-pool --region "$REGION" --user-pool-id "$id"
}

delete_main() {
  local pool replica
  pool=$(find_pool main)
  if [ -n "$pool" ]; then
    replica=$(replica_status "$pool")
    while [ "$replica" != None ]; do
      case $replica in
        ACTIVE)
          log "Deactivating the replica"
          aws cognito-idp update-user-pool-replica --region "$REGION" --user-pool-id "$pool" --region-name "$REPLICA_REGION" --status INACTIVE >/dev/null
          sleep 10 ;;
        INACTIVE)
          log "Deleting the replica"
          aws cognito-idp delete-user-pool-replica --region "$REGION" --user-pool-id "$pool" --region-name "$REPLICA_REGION" >/dev/null
          sleep 10 ;;
        *)
          log "Waiting for the replica ($replica)"
          sleep 30 ;;
      esac
      replica=$(replica_status "$pool")
    done
    delete_pool main
  fi
  delete_key main
  delete_function $PREFIX-presignup "$REPLICA_REGION"
}

delete_codes() {
  delete_pool codes
  local fn
  for fn in presignup define create verify mailbox; do
    delete_function $PREFIX-codes-$fn "$REGION"
  done
  delete_role $PREFIX-codes-lambda
  delete_key codes
}

delete_janitor() {
  log "Deleting the janitor schedule"
  unless_missing aws events remove-targets --region "$REGION" --rule $PREFIX-janitor --ids janitor
  unless_missing aws events delete-rule --region "$REGION" --name $PREFIX-janitor
  delete_function $PREFIX-janitor "$REGION"
  delete_role $PREFIX-janitor
}

delete_fixture() {
  local answer
  read -r -p "Delete the ${sections[*]} fixture in account $ACCOUNT? Type the account ID to confirm: " answer
  [ "$answer" = "$ACCOUNT" ] || { echo "Not confirmed, nothing deleted" >&2; exit 1; }

  wants janitor && delete_janitor
  wants devices && delete_pool devices
  wants codes && delete_codes
  wants main && delete_main

  if [ -z "$(find_pool main)" ] && [ -z "$(find_pool devices)" ]; then
    delete_function $PREFIX-presignup "$REGION"
    delete_role $PREFIX-lambda
  fi
  if ! wants janitor && aws lambda get-function --region "$REGION" --function-name $PREFIX-janitor >/dev/null 2>&1; then
    if [ -n "$(find_pool main)$(find_pool codes)$(find_pool devices)" ]; then
      setup_janitor
    else
      delete_janitor
    fi
  fi
  log "Deleted ${sections[*]}"
}

if [ -n "$DELETE" ]; then
  delete_fixture
  exit 0
fi

wants main && setup_main
wants codes && setup_codes
wants devices && setup_devices
wants janitor && setup_janitor

echo
echo "GitHub variables for the integration environment:"
[ -n "${MAIN_POOL:-}" ] && printf '  E2E_POOL=%s\n  E2E_CLIENT=%s\n  E2E_SECRET_CLIENT=%s\n  E2E_REPLICA_REGION=%s\n  E2E_USER=%s\n' \
  "$MAIN_POOL" "$MAIN_PUBLIC" "$MAIN_SECRET_CLIENT" "$REPLICA_REGION" "$STANDING_USER"
[ -n "${CODES_POOL:-}" ] && printf '  E2E_CODES_POOL=%s\n  E2E_CODES_CLIENT=%s\n  E2E_MAILBOX_USER=%s\n' "$CODES_POOL" "$CODES_PUBLIC" "$MAILBOX_USER"
[ -n "${DEVICES_POOL:-}" ] && printf '  E2E_DEVICES_POOL=%s\n  E2E_DEVICES_CLIENT=%s\n' "$DEVICES_POOL" "$DEVICES_PUBLIC"
[ -n "${MAIN_SECRET_CLIENT:-}" ] && echo "E2E_SECRET is the confidential client's secret: aws cognito-idp describe-user-pool-client --region $REGION --user-pool-id $MAIN_POOL --client-id $MAIN_SECRET_CLIENT --query UserPoolClient.ClientSecret --output text"
exit 0

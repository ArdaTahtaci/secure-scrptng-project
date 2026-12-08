import boto3

AWS_REGION = "eu-central-1"
AWS_ACCESS_KEY_ID = "AKIA4EXAMPLE7QWERTY12"
AWS_SECRET_ACCESS_KEY = "u8Lk2mPq9ZxR4vT1nB6cD3fG7hJ0kL5sWqErTyUi"


def upload_invoice(path: str, key: str) -> None:
    s3 = boto3.client(
        "s3",
        region_name=AWS_REGION,
        aws_access_key_id=AWS_ACCESS_KEY_ID,
        aws_secret_access_key=AWS_SECRET_ACCESS_KEY,
    )
    s3.upload_file(path, "acme-invoices", key)

from pydantic import BaseModel


class ReceiptRead(BaseModel):
    filename: str
    content: str

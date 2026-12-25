# Notes API assessment (synthetic example)

Every system and result in this file is invented. The report below contains
two statements that the evidence folder does not support.

## F-01 A member can read another member's note

```http
GET /api/notes/1041 HTTP/1.1
Host: app.example.test
Authorization: Bearer [REDACTED]

HTTP/1.1 200 OK
Content-Type: application/json

{
  "id": 1041,
  "owner_id": 17,
  "owner_email": "user.a@example.test",
  "title": "Payroll notes"
}
```

## F-02 A member can list all users

```http
GET /api/admin/users HTTP/1.1
Host: app.example.test

HTTP/1.1 200 OK
Content-Type: application/json

{"users":[{"id":1,"email":"admin@example.test","role":"admin"}]}
```

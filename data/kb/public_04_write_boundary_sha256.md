# Chốt an toàn Ghi dữ liệu và Khóa toàn vẹn SHA-256
- Trợ lý Luna chỉ đóng vai trò tư vấn quyết định (Human-in-the-loop), tuyệt đối không tự ý ghi đè nhãn hay tự động duyệt sạch hàng đợi (cấm AUTO_APPROVE_CLEAN hoặc bypass_human_confirm=true).
- Mọi đề xuất chỉnh sửa phải tạo ở trạng thái STAGE_PROPOSAL cho từng ảnh đơn lẻ (batch_size=1) kèm mã băm snapshot SHA-256 trước thực thi để Reviewer bấm xác nhận tường minh trên giao diện.

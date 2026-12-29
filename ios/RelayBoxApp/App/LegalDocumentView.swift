import SwiftUI

struct LegalDocumentView: View {
    let title: String
    let content: String

    var body: some View {
        HiddifyPageScaffold(
            title: title,
            leading: .back,
            hidesTabBar: true
        ) {
            HiddifyCard(cornerRadius: 18, padding: 16) {
                Text(content)
                    .font(.subheadline)
                    .foregroundStyle(.primary)
                    .lineSpacing(4)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
}

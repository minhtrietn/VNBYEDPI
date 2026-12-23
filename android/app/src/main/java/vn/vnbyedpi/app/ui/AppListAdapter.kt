package vn.vnbyedpi.app.ui

import android.graphics.drawable.Drawable
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.ImageView
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import vn.vnbyedpi.app.R

data class InstalledApp(
    val label: String,
    val packageName: String,
    val icon: Drawable?
)

class AppListAdapter(
    private val onToggle: (String, Boolean) -> Unit
) : RecyclerView.Adapter<AppListAdapter.Holder>() {

    private var allItems: List<InstalledApp> = emptyList()
    private var visibleItems: List<InstalledApp> = emptyList()
    private var selectedPkgs: Set<String> = emptySet()
    private var filterQuery: String = ""

    fun setApps(apps: List<InstalledApp>, selected: Set<String>) {
        allItems = apps
        selectedPkgs = selected
        applyFilter()
    }

    fun updateSelection(selected: Set<String>) {
        selectedPkgs = selected
        applyFilter()
    }

    fun setFilter(query: String) {
        filterQuery = query.trim().lowercase()
        applyFilter()
    }

    private fun applyFilter() {
        val q = filterQuery
        visibleItems = allItems
            .filter { q.isEmpty() || it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q) }
            .sortedWith(compareByDescending<InstalledApp> { it.packageName in selectedPkgs }.thenBy { it.label.lowercase() })
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val v = LayoutInflater.from(parent.context).inflate(R.layout.item_app, parent, false)
        return Holder(v)
    }

    override fun getItemCount(): Int = visibleItems.size

    override fun onBindViewHolder(holder: Holder, position: Int) {
        val item = visibleItems[position]
        holder.tvName.text = item.label
        holder.tvPkg.text = item.packageName
        holder.ivIcon.setImageDrawable(item.icon)
        holder.cb.setOnCheckedChangeListener(null)
        holder.cb.isChecked = item.packageName in selectedPkgs
        holder.itemView.setOnClickListener {
            val next = !(item.packageName in selectedPkgs)
            onToggle(item.packageName, next)
        }
        holder.cb.setOnCheckedChangeListener { _, checked ->
            onToggle(item.packageName, checked)
        }
    }

    class Holder(v: View) : RecyclerView.ViewHolder(v) {
        val ivIcon: ImageView = v.findViewById(R.id.ivAppIcon)
        val tvName: TextView = v.findViewById(R.id.tvAppName)
        val tvPkg: TextView = v.findViewById(R.id.tvAppPkg)
        val cb: CheckBox = v.findViewById(R.id.cbAppSelected)
    }
}

// Toggle a like on a post and update its button (see blog.views.like).
function like(event) {

  var button = $(event.currentTarget);
  var postId = button.data('post-id');

  $.ajax({
    type: 'POST',
    url: '/blog/like',
    data: { post_id: postId },
    dataType: 'json',
    headers: { 'X-CSRFToken': $('meta[name="csrf-token"]').attr('content') },

    success: function(data) {
      $('#likes_'.concat(postId)).text(data.likes);
      button.toggleClass('btn-info', data.is_liked);
    }
  });
}

$(document).ready(function() {
  $('[data-post-id]').on('click', like);
});
